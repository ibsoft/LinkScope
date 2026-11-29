using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace LinkScope.Remote {
    // Local file broker. System drive browsing is read-only; mutations require ACL-restricted authorized roots.
    internal sealed class FileExchange : IDisposable {
        internal const string PipeName="LinkScope.Remote.Files.v1";
        const int MaxFile=16*1024*1024, MaxUpload=16*1024*1024, MaxEntries=500, MaxFrame=24*1024*1024;
        const int MaxEncoded=((MaxUpload+2)/3)*4;
        const string TransferRoot="transfer:";
        static readonly string TransferDirectory=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"LinkScopeFileTransfers");
        static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"LinkScopeFileExchange");
        readonly SecurityIdentifier coreSid=(SecurityIdentifier)new NTAccount("NT SERVICE","LinkScope").Translate(typeof(SecurityIdentifier));
        readonly object gate=new object();
        NamedPipeServerStream active;
        Thread worker;
        volatile bool stopping;
        public void Start(){worker=new Thread(Run){IsBackground=true,Name="LinkScope file exchange"};worker.Start();}
        public void Dispose(){stopping=true;lock(gate){if(active!=null)active.Dispose();}if(worker!=null)worker.Join(1000);}
        // Only fixed, administrator-facing diagnostic strings are sent over IPC.
        sealed class ExchangeAccessException : UnauthorizedAccessException {
            internal ExchangeAccessException(string message):base(message){}
        }
        static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=MaxFrame,RecursionLimit=8};}
        void Run(){DateTime lastFault=DateTime.MinValue;while(!stopping){try{
            var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
            using(var me=WindowsIdentity.GetCurrent())acl.AddAccessRule(new PipeAccessRule(me.User,PipeAccessRights.FullControl,AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(coreSid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
            using(var pipe=new NamedPipeServerStream(PipeName,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,8192,8192,acl)){
                lock(gate){if(stopping)return;active=pipe;}
                pipe.WaitForConnection();
                using(var deadline=new Timer(delegate{try{pipe.Dispose();}catch{}},null,24000,Timeout.Infinite)){
                    // Read a bounded request before impersonation (the client must have written).
                    var request=Json().Deserialize<Dictionary<string,string>>(System.Text.Encoding.UTF8.GetString(ReadFrame(pipe,MaxFrame)));
                    bool trusted=false;pipe.RunAsClient(delegate{using(var id=WindowsIdentity.GetCurrent(true)){trusted=id!=null&&id.Groups!=null&&id.Groups.Contains(coreSid)&&new WindowsPrincipal(id).IsInRole(coreSid);}});
                    if(!trusted)continue;
                    object result;
                    try{result=Execute(request);}catch(ExchangeAccessException ex){result=new {ok=false,error=ex.Message};}catch(UnauthorizedAccessException){result=new {ok=false,error="Windows denied access. Check effective NTFS permissions for LinkScopeRemote; no privilege escalation is performed."};}catch(Exception){result=new {ok=false,error="File exchange unavailable, invalid path, or file changed. Check the directory and its permissions."};}
                    WriteFrame(pipe,System.Text.Encoding.UTF8.GetBytes(Json().Serialize(result)));
                }
            }
        }catch(Exception ex){if(!stopping){
            if(DateTime.UtcNow-lastFault>TimeSpan.FromMinutes(5)){lastFault=DateTime.UtcNow;try{System.Diagnostics.EventLog.WriteEntry(Program.Source,"File exchange IPC interrupted: "+ex.GetType().Name,System.Diagnostics.EventLogEntryType.Warning,9101);}catch{}}
            Thread.Sleep(500);
        }}finally{lock(gate)active=null;}}}
        static object PolicyValue(string key){
            try{using(var h=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))using(var k=h.OpenSubKey(@"SOFTWARE\LinkScope\RemoteManagement",false)){
                if(k==null)return null;
                var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
                SecurityIdentifier service;using(var me=WindowsIdentity.GetCurrent())service=me.User;
                var acl=k.GetAccessControl();var owner=acl.GetOwner(typeof(SecurityIdentifier));if(!acl.AreAccessRulesProtected||(!owner.Equals(admin)&&!owner.Equals(system)))return null;
                foreach(RegistryAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))){
                    if(rule.IdentityReference.Equals(admin)||rule.IdentityReference.Equals(system))continue;
                    if(!rule.IdentityReference.Equals(service)||rule.AccessControlType!=AccessControlType.Allow||(rule.RegistryRights&~RegistryRights.ReadKey)!=0)return null;
                }
                return k.GetValue(key);
            }}catch{return null;}
        }
        static bool Policy(string key){object value=PolicyValue(key);return value is int&&(int)value==1;}
        const string WritePrefix="write:";
        static string[] WritableRoots(){
            var configured=PolicyValue("WritableRoots") as string[];
            if(configured==null)return new string[0];
            var roots=new List<string>();foreach(string raw in configured.Take(32))try{
                if(string.IsNullOrEmpty(raw)||!IsDrive(raw)||raw.Length>500)continue;
                string full=Path.GetFullPath(raw).TrimEnd('\\');
                if(full.Length<4||!string.Equals(raw.TrimEnd('\\'),full,StringComparison.OrdinalIgnoreCase)||!FixedNtfs(Path.GetPathRoot(full))||ProtectedWritePath(full))continue;
                if(full.Substring(3).Split('\\').Any(x=>!ValidName(x)))continue;
                if(!roots.Any(x=>string.Equals(x,full,StringComparison.OrdinalIgnoreCase)))roots.Add(full);
            }catch{}return roots.ToArray();
        }
        static bool IsWritePath(string path){return path!=null&&path.StartsWith(WritePrefix,StringComparison.Ordinal);}
        static string WritableRoot(string path){
            if(!IsWritePath(path))return null;
            string absolute=path.Substring(WritePrefix.Length);
            return WritableRoots().Where(x=>Under(absolute,x)).OrderByDescending(x=>x.Length).FirstOrDefault();
        }
        static bool IsWritable(string path){return IsTransfer(path)||WritableRoot(path)!=null;}
        static bool IsWritableRoot(string path){return path==TransferRoot||IsWritePath(path)&&string.Equals(path.Substring(WritePrefix.Length),WritableRoot(path),StringComparison.OrdinalIgnoreCase);}
        static void RequireWritePath(string path){RequireEntitlement();if(IsTransfer(path)){RequireWrite();return;}if(WritableRoot(path)==null)throw new ExchangeAccessException("Changes require an administrator-authorized writable folder.");}
        static string Hash(byte[] bytes){using(var sha=System.Security.Cryptography.SHA256.Create())return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
        static bool HashText(string hash){return hash!=null&&hash.Length==64&&hash.All(c=>(c>='0'&&c<='9')||(c>='a'&&c<='f'));}
        static void CheckText(byte[] bytes){string text=new System.Text.UTF8Encoding(false,true).GetString(bytes);if(text.Any(c=>char.IsControl(c)&&c!='\r'&&c!='\n'&&c!='\t'))throw new ExchangeAccessException("Only UTF-8 text files can be edited.");}
        static bool IsTransfer(string path){return path==TransferRoot||path.StartsWith(TransferRoot+"\\",StringComparison.Ordinal);}
        static bool IsDrive(string path){return path.Length>=3&&path[1]==':'&&path[2]=='\\'&&((path[0]>='A'&&path[0]<='Z')||(path[0]>='a'&&path[0]<='z'));}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)] static extern uint QueryDosDeviceW(string name,System.Text.StringBuilder target,int size);
        static string Device(string volume){var b=new System.Text.StringBuilder(4096);return QueryDosDeviceW(volume.TrimEnd('\\'),b,b.Capacity)==0?null:b.ToString().Split('\0')[0];}
        static bool FixedNtfs(string volume){try{var d=new DriveInfo(volume);string device=Device(d.Name);return d.DriveType==DriveType.Fixed&&d.IsReady&&d.DriveFormat=="NTFS"&&device!=null&&device.StartsWith(@"\Device\HarddiskVolume",StringComparison.OrdinalIgnoreCase);}catch{return false;}}
        static bool Under(string path,string root){return !string.IsNullOrEmpty(root)&&(string.Equals(path.TrimEnd('\\'),root.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase)||path.StartsWith(root.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase));}
        static bool SameVolumePathUnder(string path,string protectedRoot){
            if(Under(path,protectedRoot))return true;
            string volume=Path.GetPathRoot(path),protectedVolume=Path.GetPathRoot(protectedRoot);if(string.IsNullOrEmpty(volume)||string.IsNullOrEmpty(protectedVolume))return false;
            string a=Device(volume),b=Device(protectedVolume);if(a==null||b==null||!string.Equals(a,b,StringComparison.OrdinalIgnoreCase))return false;
            return Under(path.Substring(volume.Length),protectedRoot.Substring(protectedVolume.Length));
        }
        static bool ProtectedWritePath(string path){
            // Writable roots may not overlap the operating system, installed binaries, or the application's private data.
            string pd=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string[] blocked={Environment.GetFolderPath(Environment.SpecialFolder.Windows),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),Path.Combine(pd,"LinkScope"),Path.Combine(pd,"Microsoft","Crypto"),Root,TransferDirectory,AppDomain.CurrentDomain.BaseDirectory};
            return PrivatePath(path)||blocked.Any(x=>!string.IsNullOrEmpty(x)&&(SameVolumePathUnder(path,x)||SameVolumePathUnder(x,path)));
        }
        static bool PrivatePath(string path){
            string pd=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),pf=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return new[]{Path.Combine(pd,"LinkScope"),Path.Combine(pf,"LinkScope"),Path.Combine(pf,"LinkScope Remote Management"),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),"LinkScope"),AppDomain.CurrentDomain.BaseDirectory,TransferDirectory,Path.Combine(win,"System32","config"),Path.Combine(win,"ServiceProfiles"),Path.Combine(win,"System32","Tasks"),Path.Combine(pd,"Microsoft","Crypto")}.Any(x=>SameVolumePathUnder(path,x))||new[]{"System Volume Information","$Recycle.Bin"}.Any(x=>Under(path,Path.Combine(Path.GetPathRoot(path),x)));
        }
        static bool Absent(string path){try{File.GetAttributes(path);return false;}catch(FileNotFoundException){return true;}catch(DirectoryNotFoundException){return true;}}
        static void RequireEntitlement(){var e=Entitlements.Check();if(e.State!="verified"||(e.Features&2)==0)throw new ExchangeAccessException("A valid File Manager license is required.");}
        static void RequireWrite(){RequireEntitlement();if(!Policy("EnableTransferWrites"))throw new ExchangeAccessException("Transfer workspace writes have not been enabled by a Windows administrator.");}
        static string Value(Dictionary<string,string> request,string key){string value;return request.TryGetValue(key,out value)?value:null;}
        // Every path is reopened with non-reparse, non-delete-sharing handles. Only the dedicated
        // transfer workspace and separately authorized ACL-restricted folders can be modified.
        static string OpenPath(string relative,bool directory,List<SafeFileHandle> handles,bool deleteAccess=false){
            bool transfer=IsTransfer(relative),drive=IsDrive(relative),custom=IsWritePath(relative);
            string authorized=custom?WritableRoot(relative):null;if(custom&&authorized==null)throw new ExchangeAccessException("Writable folder is not authorized by Windows policy.");
            if(drive&&!Policy("ReadAllFixedDrives"))throw new ExchangeAccessException("Fixed-drive browsing is disabled by Windows policy.");
            if(transfer&&!Policy("EnableTransferWrites"))throw new ExchangeAccessException("Transfer workspace is disabled by Windows policy.");
            if(!transfer&&!custom&&!drive)throw new ExchangeAccessException("Select an authorized root.");
            string root=transfer?TransferDirectory:custom?authorized:relative.Substring(0,3);
            string tail=transfer?(relative.Length==TransferRoot.Length?"":relative.Substring(TransferRoot.Length+1)):custom?(relative.Length==WritePrefix.Length+root.Length?"":relative.Substring(WritePrefix.Length+root.Length+1)):drive?relative.Substring(3):relative;
            string[] parts=tail.Length==0?new string[0]:tail.Split('\\');
            if(parts.Any(p=>!ValidName(p))||(!directory&&parts.Length==0))throw new IOException();
            string volume=Path.GetPathRoot(root),current=volume;
            if(!FixedNtfs(volume))throw new ExchangeAccessException("Only online local fixed NTFS drives are supported.");
            handles.Add(OpenPlain(volume,true,false,root==volume&&parts.Length==0&&directory));
            string rootTail=root.Substring(volume.Length);
            if(rootTail.Length!=0)foreach(var part in rootTail.Split('\\')){current=Path.Combine(current,part);handles.Add(OpenPlain(current,true,false,string.Equals(current,root,StringComparison.OrdinalIgnoreCase)&&parts.Length==0&&directory));}
            if(transfer||custom)CheckTransferAcl(current,true,true);
            for(int i=0;i<parts.Length;i++){
                current=Path.Combine(current,parts[i]);bool dir=directory||i<parts.Length-1;
                if((drive&&PrivatePath(current))||(custom&&ProtectedWritePath(current)))throw new ExchangeAccessException("This directory is reserved for security or operating-system data.");
                handles.Add(OpenPlain(current,dir,deleteAccess&&i==parts.Length-1,dir&&i==parts.Length-1));
                if(transfer||custom)CheckTransferAcl(current,dir,false);
            }
            return current;
        }
        static object Execute(Dictionary<string,string> request){
            RequireEntitlement();
            if(request==null||request.Keys.Any(k=>!new[]{"action","path","name","data","target"}.Contains(k)))throw new IOException();
            string action=Value(request,"action"),relative=Value(request,"path"),name=Value(request,"name"),data=Value(request,"data"),target=Value(request,"target");
            if(relative==null||relative.Length>700||!new[]{"drives","list","download","upload","mkdir","rename","delete","move","edit","replace"}.Contains(action))throw new IOException();
            bool mutation=action=="upload"||action=="mkdir"||action=="rename"||action=="delete"||action=="move"||action=="edit"||action=="replace";
            if(mutation)RequireWritePath(relative);
            if(action=="drives"){
                if(relative!="")throw new IOException();
                var roots=new List<object>();
                if(Policy("EnableTransferWrites"))roots.Add(new {path=TransferRoot,label="Transfer workspace (read/write)",displayPath=TransferDirectory,writable=true});
                foreach(string folder in WritableRoots())roots.Add(new {path=WritePrefix+folder,label=folder+" (authorized read/write)",displayPath=folder,writable=true});
                bool all=Policy("ReadAllFixedDrives");if(all)foreach(var d in DriveInfo.GetDrives())if(FixedNtfs(d.Name))roots.Add(new {path=d.Name,label=d.Name+"  Local NTFS (read-only)",displayPath=d.Name,writable=false});
                RequireEntitlement();return new {ok=true,roots=roots,driveBrowsing=all,uploadLimit=MaxUpload,downloadLimit=MaxFile};
            }
            if(!IsTransfer(relative)&&!IsDrive(relative)&&!IsWritePath(relative))throw new ExchangeAccessException("Select a fixed drive or an authorized writable directory.");
            if(action=="upload"||action=="mkdir"||action=="rename"){if(!ValidName(name))throw new IOException();}
            if(action=="move"&&(string.IsNullOrEmpty(target)||target.Length>700||!IsWritable(target)))throw new IOException();
            if(action=="move"&&!(IsTransfer(relative)&&IsTransfer(target))&&!string.Equals(WritableRoot(relative),WritableRoot(target),StringComparison.OrdinalIgnoreCase))throw new ExchangeAccessException("Moving between independently authorized roots is not supported. Copy then verify before deleting the original.");
            if((action=="rename"||action=="delete"||action=="move"||action=="edit"||action=="replace")&&IsWritableRoot(relative))throw new IOException();
            if((action=="edit"||action=="replace")&&(!HashText(target)||data==null||data.Length>MaxEncoded))throw new IOException();
            var handles=new List<SafeFileHandle>();
            try{
                bool dir=action=="list"||action=="upload"||action=="mkdir";
                // Rename/move require authorized roots; deletion of directories is empty-only.
                if(action=="rename"||action=="delete"||action=="move"){
                    // Determine type without following a caller-supplied path. First pin its parent.
                    int slash=relative.LastIndexOf('\\');if(slash<0)throw new IOException();
                    string parent=relative.Substring(0,slash),leaf=relative.Substring(slash+1);if(!ValidName(leaf))throw new IOException();
                    string pinnedParent=OpenPath(parent,true,handles);string itemPath=Path.Combine(pinnedParent,leaf);
                    if(IsWritePath(relative)&&ProtectedWritePath(itemPath))throw new ExchangeAccessException("Reserved path.");
                    var attrs=File.GetAttributes(itemPath);if((attrs&FileAttributes.ReparsePoint)!=0)throw new IOException();
                    dir=(attrs&FileAttributes.Directory)!=0;
                    using(var h=OpenPlain(itemPath,dir,true)){
                        CheckTransferAcl(itemPath,dir,false);
                        if(action=="delete"){
                            if(dir&&Directory.EnumerateFileSystemEntries(itemPath).Any())throw new ExchangeAccessException("Only empty directories can be deleted.");
                            RequireWritePath(relative);byte flag=1;if(!SetFileInformationByHandle(h,4,ref flag,1))throw new ExchangeAccessException("Windows refused deletion (error "+Marshal.GetLastWin32Error()+").");
                        }else{
                            string destinationParent=action=="move"?OpenPath(target,true,handles):pinnedParent;
                            if(dir&&Under(destinationParent,itemPath))throw new ExchangeAccessException("A directory cannot be moved inside itself.");
                            string destination=Path.Combine(destinationParent,action=="move"?leaf:name);
                            if(IsWritePath(action=="move"?target:relative)&&ProtectedWritePath(destination))throw new ExchangeAccessException("Reserved destination.");
                            if(!Absent(destination))throw new ExchangeAccessException("Destination already exists. Overwriting is not allowed.");
                            RequireWritePath(relative);if(action=="move")RequireWritePath(target);RenameHandle(h,destination);
                        }
                    }
                    if(!Absent(itemPath))throw new ExchangeAccessException("The original is still present; operation could not be verified.");
                    return new {ok=true};
                }
                if(action=="edit"||action=="replace"){
                    int slash=relative.LastIndexOf('\\');if(slash<0)throw new IOException();
                    string parent=relative.Substring(0,slash),leaf=relative.Substring(slash+1);if(!ValidName(leaf))throw new IOException();
                    string pinnedParent=OpenPath(parent,true,handles),itemPath=Path.Combine(pinnedParent,leaf);
                    if(IsWritePath(relative)&&ProtectedWritePath(itemPath))throw new ExchangeAccessException("Reserved path.");
                    byte[] replacement=Convert.FromBase64String(data);if(replacement.Length>MaxUpload)throw new IOException();if(action=="edit")CheckText(replacement);
                    string temporary=Path.Combine(pinnedParent,".ls-transfer-"+Guid.NewGuid().ToString("N")+".tmp"),backup=temporary+".backup";
                    try{
                        using(var output=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){output.Write(replacement,0,replacement.Length);output.Flush(true);}
                        using(var h=OpenPlain(temporary,false))CheckTransferAcl(temporary,false,false);
                        using(var h=OpenPlain(itemPath,false)){
                            CheckTransferAcl(itemPath,false,false);
                            using(var input=new FileStream(h,FileAccess.Read)){
                                if(input.Length>MaxUpload)throw new ExchangeAccessException("File is too large for the text editor.");
                                byte[] original=new byte[(int)input.Length];ReadExact(input,original);if(action=="edit")CheckText(original);
                                if(Hash(original)!=target)throw new ExchangeAccessException("File changed since opening. Reload it before saving.");
                            }
                        }
                        // Only the serialized broker and trusted local administrators can write in this ACL-restricted root.
                        // File.Replace preserves destination metadata and retains a backup until readback succeeds.
                        RequireWritePath(relative);File.Replace(temporary,itemPath,backup,false);
                        using(var h=OpenPlain(itemPath,false)){
                            CheckTransferAcl(itemPath,false,false);using(var input=new FileStream(h,FileAccess.Read)){
                                if(input.Length!=replacement.Length)throw new IOException();byte[] verified=new byte[replacement.Length];ReadExact(input,verified);if(Hash(verified)!=Hash(replacement))throw new IOException();
                            }
                        }
                        try{File.Delete(backup);}catch{throw new ExchangeAccessException("Replacement saved and verified, but a recovery backup remains. Contact the Windows administrator before retrying.");}
                        return new {ok=true};
                    }catch(ExchangeAccessException){throw;}catch(Exception){throw new ExchangeAccessException("Replacement could not be verified. Inspect the original and any .ls-transfer recovery backup before retrying.");}
                    finally{if(File.Exists(temporary))try{File.Delete(temporary);}catch{}}
                }
                string current=OpenPath(relative,dir,handles);
                if(action=="list"){
                    bool truncated;var entries=ListDirectory(handles[handles.Count-1],current,IsDrive(relative)||IsWritePath(relative),out truncated);
                    RequireEntitlement();if(IsDrive(relative)&&!Policy("ReadAllFixedDrives"))throw new ExchangeAccessException("Drive browsing policy changed.");if(IsTransfer(relative)||IsWritePath(relative))RequireWritePath(relative);
                    return new {ok=true,entries=entries,truncated=truncated,displayPath=current,writable=IsWritable(relative)};
                }
                if(action=="mkdir"||action=="upload"){
                    string destination=Path.Combine(current,name);
                    if(IsWritePath(relative)&&ProtectedWritePath(destination))throw new ExchangeAccessException("Reserved destination.");
                    if(!Absent(destination))throw new ExchangeAccessException("Destination already exists. Overwriting is not allowed.");
                    RequireWritePath(relative);
                    if(action=="mkdir"){Directory.CreateDirectory(destination);using(var h=OpenPlain(destination,true))CheckTransferAcl(destination,true,false);return new {ok=true};}
                    if(data==null||data.Length>MaxEncoded)throw new IOException();byte[] bytes=Convert.FromBase64String(data);if(bytes.Length>MaxUpload)throw new IOException();
                    // The authenticated core broker has scanned these exact bytes before submitting them.
                    // Staging stays inside an ACL-restricted transfer directory and cannot overwrite a file.
                    string temporary=Path.Combine(current,".ls-transfer-"+Guid.NewGuid().ToString("N")+".tmp");
                    try{
                        using(var output=new FileStream(temporary,FileMode.CreateNew,FileAccess.Write,FileShare.None)){output.Write(bytes,0,bytes.Length);output.Flush(true);}
                        using(var h=OpenPlain(temporary,false,true)){CheckTransferAcl(temporary,false,false);RequireWritePath(relative);RenameHandle(h,destination);}
                    }finally{if(File.Exists(temporary))try{File.Delete(temporary);}catch{}}
                    using(var h=OpenPlain(destination,false))CheckTransferAcl(destination,false,false);
                    return new {ok=true};
                }
                var handle=handles[handles.Count-1];
                using(var stream=new FileStream(handle,FileAccess.Read)){
                    if(stream.Length>MaxFile)return new {ok=false,error="Download exceeds the maximum supported file transfer size (16 MiB)."};
                    byte[] bytes=new byte[(int)stream.Length];ReadExact(stream,bytes);if(stream.ReadByte()!=-1)throw new IOException();
                    Info info;if(!GetFileInformationByHandle(handle,out info)||info.Links!=1)throw new IOException();
                    RequireEntitlement();if(IsDrive(relative)&&!Policy("ReadAllFixedDrives"))throw new ExchangeAccessException("Drive browsing policy changed.");if(IsTransfer(relative)||IsWritePath(relative))RequireWritePath(relative);
                    return new {ok=true,data=Convert.ToBase64String(bytes)};
                }
            }finally{foreach(var h in handles)h.Dispose();}
        }
        // FILE_ID_BOTH_DIR_INFO enumeration uses the already-open directory handle, not a second path lookup.
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h,int kind,IntPtr data,uint size);
        static List<object> ListDirectory(SafeFileHandle h,string current,bool drive,out bool truncated){
            const int capacity=65536, nameOffset=104;var entries=new List<object>();int examined=0;truncated=false;IntPtr buffer=Marshal.AllocHGlobal(capacity);
            try{int kind=11;while(true){
                if(!GetFileInformationByHandleEx(h,kind,buffer,capacity)){int error=Marshal.GetLastWin32Error();if(error==18)break;if(error==5)throw new UnauthorizedAccessException();throw new IOException("Windows directory enumeration failed: "+error);}
                kind=10;int offset=0;
                while(true){
                    if(offset<0||offset>capacity-nameOffset)throw new IOException();IntPtr entry=IntPtr.Add(buffer,offset);
                    int next=Marshal.ReadInt32(entry,0),length=Marshal.ReadInt32(entry,60);uint attr=unchecked((uint)Marshal.ReadInt32(entry,56));
                    if(length<2||(length&1)!=0||length>capacity-offset-nameOffset||(next!=0&&(next<nameOffset+length||(next&7)!=0||next>capacity-offset)))throw new IOException();
                    string leaf=Marshal.PtrToStringUni(IntPtr.Add(entry,nameOffset),length/2);
                    if(leaf!="."&&leaf!=".."){
                        if(++examined>MaxEntries){truncated=true;return entries;}
                        if(ValidName(leaf)){
                            bool directory=(attr&0x10)!=0,blocked=(attr&0x400)!=0||(drive&&PrivatePath(Path.Combine(current,leaf)));long? size=null;string modified=null;
                            if(!blocked){long fileSize=Marshal.ReadInt64(entry,40);if(!directory&&fileSize>=0)size=fileSize;try{modified=DateTime.FromFileTimeUtc(Marshal.ReadInt64(entry,24)).ToString("o");}catch(ArgumentOutOfRangeException){}}
                            entries.Add(new {name=leaf,directory=directory,blocked=blocked,size=size,modified=modified});
                        }
                    }
                    if(next==0)break;offset+=next;
                }
            }return entries;}finally{Marshal.FreeHGlobal(buffer);}
        }
        static void CheckTransferAcl(string path,bool directory,bool root){
            var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
            SecurityIdentifier service;using(var me=WindowsIdentity.GetCurrent())service=me.User;
            FileSystemSecurity acl=directory?(FileSystemSecurity)Directory.GetAccessControl(path):File.GetAccessControl(path);
            var owner=acl.GetOwner(typeof(SecurityIdentifier));if((root&&!acl.AreAccessRulesProtected)||(!owner.Equals(admin)&&!owner.Equals(system)&&(root||!owner.Equals(service))))throw new ExchangeAccessException("Transfer workspace ownership or inheritance is unsafe.");
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))){
                if(rule.IdentityReference.Equals(admin)||rule.IdentityReference.Equals(system))continue;
                if(!rule.IdentityReference.Equals(service)||rule.AccessControlType!=AccessControlType.Allow||(rule.FileSystemRights&~(FileSystemRights.Modify|FileSystemRights.Synchronize))!=0)throw new ExchangeAccessException("Transfer workspace ACL permits unexpected access.");
            }
        }
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref byte data,uint size);
        [DllImport("kernel32.dll",SetLastError=true,EntryPoint="SetFileInformationByHandle")] static extern bool SetRenameInformation(SafeFileHandle h,int kind,IntPtr data,uint size);
        static void RenameHandle(SafeFileHandle h,string destination){
            byte[] name=System.Text.Encoding.Unicode.GetBytes(destination);int pointerOffset=IntPtr.Size==8?8:4;int lengthOffset=pointerOffset+IntPtr.Size,offset=lengthOffset+4;int size=offset+name.Length+2;
            IntPtr buffer=Marshal.AllocHGlobal(size);try{for(int i=0;i<size;i++)Marshal.WriteByte(buffer,i,0);Marshal.WriteInt32(buffer,lengthOffset,name.Length);Marshal.Copy(name,0,IntPtr.Add(buffer,offset),name.Length);
                // FILE_RENAME_INFO, ReplaceIfExists=false, RootDirectory=null, full DOS destination.
                if(!SetRenameInformation(h,3,buffer,(uint)size))throw new ExchangeAccessException("Windows refused rename or destination exists (error "+Marshal.GetLastWin32Error()+").");
                var actual=new System.Text.StringBuilder(32768);uint count=GetFinalPathNameByHandleW(h,actual,(uint)actual.Capacity,0);
                if(count==0||count>=actual.Capacity||!string.Equals(actual.ToString(),@"\\?\"+Path.GetFullPath(destination),StringComparison.OrdinalIgnoreCase))throw new ExchangeAccessException("Rename was requested but the new path could not be verified; inspect the folder before retrying.");
            }finally{Marshal.FreeHGlobal(buffer);}
        }
        static bool ValidName(string name){
            if(string.IsNullOrEmpty(name)||name.StartsWith(".ls-transfer-",StringComparison.OrdinalIgnoreCase)||name.Length>255||name=="."||name==".."||name.EndsWith(".",StringComparison.Ordinal)||name.EndsWith(" ",StringComparison.Ordinal)||name.IndexOfAny(Path.GetInvalidFileNameChars())>=0||name.Contains(":"))return false;
            string stem=name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if(new[]{"CON","PRN","AUX","NUL","CONIN$","CONOUT$"}.Contains(stem)||((stem.StartsWith("COM")||stem.StartsWith("LPT"))&&stem.Length==4&&"123456789¹²³".Contains(stem[3])))return false;
            return !name.Any(c=>char.IsControl(c)||c=='\u202e'||c=='\u202d');
        }
        [StructLayout(LayoutKind.Sequential)] struct Info{internal uint Attributes;internal System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;internal uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;}
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)] static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,System.Text.StringBuilder path,uint size,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetFileType(SafeFileHandle h);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
        static SafeFileHandle OpenPlain(string path,bool dir,bool deleteAccess=false,bool listAccess=false){
            // Directory: read attributes, share read/write but not delete. File: read, deny write/delete while copying.
            var h=CreateFileW(path,(dir?0x80u:0x80000000u)|(deleteAccess?0x10000u:0u)|(listAccess?1u:0u),dir?3u:1u,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();if(error==5)throw new UnauthorizedAccessException();throw new IOException("Windows open failed: "+error);}
            Info info;if(GetFileType(h)!=1||!GetFileInformationByHandle(h,out info)||(info.Attributes&0x400)!=0||((info.Attributes&0x10)!=0)!=dir||(!dir&&info.Links!=1)){h.Dispose();throw new IOException();}
            var finalPath=new System.Text.StringBuilder(32768);uint count=GetFinalPathNameByHandleW(h,finalPath,(uint)finalPath.Capacity,0);
            string expected=@"\\?\"+Path.GetFullPath(path);
            if(count==0||count>=finalPath.Capacity||!string.Equals(finalPath.ToString().TrimEnd('\\'),expected.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase)){h.Dispose();throw new IOException();}
            return h;
        }
        internal static void ReadExact(Stream stream,byte[] buffer){int pos=0;while(pos<buffer.Length){int n=stream.Read(buffer,pos,buffer.Length-pos);if(n<=0)throw new EndOfStreamException();pos+=n;}}
        internal static byte[] ReadFrame(Stream stream,int max){var len=new byte[4];ReadExact(stream,len);int n=BitConverter.ToInt32(len,0);if(n<1||n>max)throw new IOException();var body=new byte[n];ReadExact(stream,body);return body;}
        internal static void WriteFrame(Stream stream,byte[] body){var len=BitConverter.GetBytes(body.Length);stream.Write(len,0,4);stream.Write(body,0,body.Length);stream.Flush();}
    }
}
