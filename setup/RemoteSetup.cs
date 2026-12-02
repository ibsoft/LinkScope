using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.ServiceProcess;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Linq;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;

internal static partial class Setup {
    const string RemoteName="LinkScopeRemote", RemoteSource="LinkScope Remote Management";
    static readonly string RemoteDir=Path.Combine(ProgramFiles,"LinkScope Remote Management");
    static readonly string RemoteExe=Path.Combine(RemoteDir,"LinkScope.RemoteService.exe");
    static string RemoteCommand {get{return "\""+RemoteExe+"\" --service";}}
    static SecurityIdentifier RemoteSid() {
        using(var sha=SHA1.Create()) {
            var h=sha.ComputeHash(Encoding.Unicode.GetBytes(RemoteName.ToUpperInvariant()));
            return new SecurityIdentifier("S-1-5-80-"+string.Join("-",Enumerable.Range(0,5).Select(i=>BitConverter.ToUInt32(h,i*4).ToString(System.Globalization.CultureInfo.InvariantCulture))));
        }
    }
    static bool RemoteRegistered() {
        using(var k=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\"+RemoteName)) {
            if(k==null)return false;
            if(!string.Equals(Convert.ToString(k.GetValue("ImagePath")),RemoteCommand,StringComparison.OrdinalIgnoreCase)||
               !string.Equals(Convert.ToString(k.GetValue("ObjectName")),@"NT SERVICE\LinkScopeRemote",StringComparison.OrdinalIgnoreCase)||Convert.ToInt32(k.GetValue("Type"))!=16)
                throw new IOException("Unexpected LinkScopeRemote registration; inspect it before setup.");
            return true;
        }
    }
    static void RemotePlain(string path) {
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Remote setup refuses linked path: "+path);
        for(var d=new DirectoryInfo(Path.GetDirectoryName(path));d!=null;d=d.Parent)
            if((d.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException("Remote setup refuses linked parent: "+d.FullName);
    }
    static string RemoteQuote(string arg) {
        var b=new StringBuilder("\"");int slashes=0;
        foreach(char c in arg){if(c=='\\'){slashes++;continue;}if(c=='\"'){b.Append('\\',2*slashes+1);b.Append('"');}else{b.Append('\\',slashes);b.Append(c);}slashes=0;}
        b.Append('\\',2*slashes);b.Append('"');return b.ToString();
    }
    static void RemoteSc(TextWriter log,params string[] args) {
        int rc=RunHidden(Path.Combine(Environment.SystemDirectory,"sc.exe"),string.Join(" ",args.Select(RemoteQuote)),Environment.SystemDirectory,log);
        if(rc!=0)throw new Win32Exception(rc,"Remote service SCM operation failed: "+args[0]+" ("+rc+"): "+new Win32Exception(rc).Message);
    }
    // Virtual service accounts require a NULL password, not an empty string.
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern IntPtr CreateServiceW(IntPtr manager,string name,string display,uint access,uint type,uint start,uint error,string binary,string group,IntPtr tag,string dependencies,string account,string password);
    static void CreateRemoteService(TextWriter log) {
        IntPtr manager=OpenSCManagerW(null,null,0x0002); // SC_MANAGER_CREATE_SERVICE
        if(manager==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr service=CreateServiceW(manager,RemoteName,RemoteSource,0x0004,0x10,2,1,RemoteCommand,null,IntPtr.Zero,null,@"NT SERVICE\LinkScopeRemote",null);
            if(service==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
            CloseServiceHandle(service);
            log.WriteLine("SCM: created LinkScopeRemote as a virtual service account (automatic startup).");log.Flush();
        } finally {CloseServiceHandle(manager);}
    }
    static void RemoteStep(TextWriter log,string step){log.WriteLine("Remote Management: "+step);log.Flush();}
    static int ProvisionRemote(string stage,TextWriter log,string logPath){
        return ProvisionRemote(stage,log,logPath,true);
    }
    static int ProvisionRemote(string stage,TextWriter log,string logPath,bool installDesktop){
        try {
            // Serialize with the main service installer and maintenance tasks. Do not change core policies.
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"LinkScope");
            string gatePath=Path.Combine(root,"maintenance.lock");
            RemotePlain(gatePath);
            using(var gate=new FileStream(gatePath,FileMode.Open,FileAccess.ReadWrite,FileShare.None))InstallRemote(stage,log,installDesktop);
            return 0;
        }catch(Exception ex){
            log.WriteLine("Remote Management installation failed: "+ex);log.Flush();
            MessageBoxRemoteFailure(ex,logPath);
            return 22;
        }
    }
    static void MessageBoxRemoteFailure(Exception ex,string logPath){
        var native=ex as Win32Exception ?? ex.GetBaseException() as Win32Exception;
        string detail=ex.Message+(native==null?"":" (Windows error "+native.NativeErrorCode+")");
        // This is a separate failure from core/audit readiness; never silently succeed.

        System.Windows.Forms.MessageBox.Show("Remote Management could not be installed or repaired.\r\n\r\n"+detail+"\r\n\r\nSetup log: "+logPath,"LinkScope Setup | Remote Management",System.Windows.Forms.MessageBoxButtons.OK,System.Windows.Forms.MessageBoxIcon.Error);
    }
    static void StopRemote() {
        if(!RemoteRegistered())return;
        using(var svc=new ServiceController(RemoteName)) {
            if(svc.Status==ServiceControllerStatus.StartPending)svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
            svc.Refresh();if(svc.Status!=ServiceControllerStatus.Stopped){if(svc.Status!=ServiceControllerStatus.StopPending)svc.Stop();svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(45));}
        }
    }
    static void RemoteLicenseAccess(bool grant) {
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"LinkScope"), settings=Path.Combine(root,"settings"), license=Path.Combine(settings,"remote-license.json");
        var sid=RemoteSid();
        foreach(string path in new[]{root,settings,license}) {
            bool file=path==license;
            if(file?!File.Exists(path):!Directory.Exists(path)){if(grant&&!file)throw new IOException("Missing LinkScope settings path.");continue;}
            RemotePlain(path);
            FileSystemSecurity acl=file?(FileSystemSecurity)File.GetAccessControl(path):Directory.GetAccessControl(path);
            if(grant)acl.SetAccessRule(new FileSystemAccessRule(sid,file?FileSystemRights.Read:FileSystemRights.Traverse|FileSystemRights.ReadAttributes|FileSystemRights.Synchronize,AccessControlType.Allow));
            else foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,false,typeof(SecurityIdentifier)))if(rule.IdentityReference.Equals(sid))acl.RemoveAccessRuleSpecific(rule);
            if(file)File.SetAccessControl(path,(FileSecurity)acl);else Directory.SetAccessControl(path,(DirectorySecurity)acl);
        }
    }
    static void ProvisionFileManagerPolicy(TextWriter log) {
        using(var baseKey=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64)) {
            const string keyPath=@"SOFTWARE\LinkScope\RemoteManagement";
            var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
            var service=RemoteSid();
            // Never enable a policy that an untrusted account can modify.
            RegistryKey key=baseKey.OpenSubKey(keyPath,true);
            if(key==null) {
                var acl=new RegistrySecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(admin);
                foreach(var sid in new[]{admin,system,service})acl.AddAccessRule(new RegistryAccessRule(sid,sid.Equals(service)?RegistryRights.ReadKey:RegistryRights.FullControl,InheritanceFlags.None,PropagationFlags.None,AccessControlType.Allow));
                key=baseKey.CreateSubKey(keyPath,RegistryKeyPermissionCheck.ReadWriteSubTree,acl);
            }
            if(key==null)throw new IOException("Cannot create protected File Manager policy.");
            using(key) {
                var acl=key.GetAccessControl();var owner=acl.GetOwner(typeof(SecurityIdentifier));
                if(!acl.AreAccessRulesProtected||(!owner.Equals(admin)&&!owner.Equals(system)))throw new IOException("File Manager policy has unexpected ownership or inherited permissions. Inspect its registry ACL before retrying setup.");
                bool serviceRead=false;
                foreach(RegistryAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                    if(rule.IdentityReference.Equals(admin)||rule.IdentityReference.Equals(system))continue;
                    if(!rule.IdentityReference.Equals(service)||rule.AccessControlType!=AccessControlType.Allow||(rule.RegistryRights&~RegistryRights.ReadKey)!=0)throw new IOException("File Manager policy has unexpected registry permissions. Inspect its ACL before retrying setup.");
                    if((rule.RegistryRights&RegistryRights.ReadKey)==RegistryRights.ReadKey)serviceRead=true;
                }
                if(!serviceRead)throw new IOException("File Manager policy does not grant the Remote Management service read access.");
                // The requested installation default applies to fresh installs, upgrades and repair.
                // Enable the restricted transfer workspace as requested; do not modify WritableRoots.
                key.SetValue("ReadAllFixedDrives",1,RegistryValueKind.DWord);
                key.SetValue("EnableTransferWrites",1,RegistryValueKind.DWord);
                key.Flush();
                if(key.GetValueKind("ReadAllFixedDrives")!=RegistryValueKind.DWord||!object.Equals(key.GetValue("ReadAllFixedDrives"),1))throw new IOException("Fixed-drive browsing policy could not be verified.");
                if(key.GetValueKind("EnableTransferWrites")!=RegistryValueKind.DWord||!object.Equals(key.GetValue("EnableTransferWrites"),1))throw new IOException("Transfer workspace write policy could not be verified.");
                log.WriteLine("File Manager: ReadAllFixedDrives=1 and EnableTransferWrites=1 verified (64-bit HKLM). Windows ACLs and reserved paths remain enforced.");log.Flush();
            }
        }
    }
    static void ProvisionTransferWorkspace(TextWriter log) {
        string path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"LinkScopeFileTransfers");
        try {
            RemotePlain(Path.GetDirectoryName(path));
            var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
            var service=RemoteSid();
            if(!Directory.Exists(path)){
                var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(admin);
                foreach(var sid in new[]{admin,system,service})acl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(service)?FileSystemRights.Modify:FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                Directory.CreateDirectory(path,acl);
            }
            RemotePlain(path);
            var actual=Directory.GetAccessControl(path);var owner=actual.GetOwner(typeof(SecurityIdentifier));
            if(!actual.AreAccessRulesProtected||(!owner.Equals(admin)&&!owner.Equals(system)))throw new IOException("Transfer workspace owner or inheritance is unexpected.");
            bool modify=false;
            foreach(FileSystemAccessRule rule in actual.GetAccessRules(true,true,typeof(SecurityIdentifier))){
                if(rule.IdentityReference.Equals(admin)||rule.IdentityReference.Equals(system))continue;
                if(!rule.IdentityReference.Equals(service)||rule.AccessControlType!=AccessControlType.Allow||(rule.FileSystemRights&~(FileSystemRights.Modify|FileSystemRights.Synchronize))!=0)throw new IOException("Transfer workspace ACL permits unexpected access.");
                if((rule.FileSystemRights&FileSystemRights.Modify)==FileSystemRights.Modify&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&(rule.InheritanceFlags&(InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit))==(InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit))modify=true;
            }
            if(!modify)throw new IOException("Transfer workspace does not grant service Modify access with inheritance.");
            log.WriteLine("Transfer workspace ACL verified; existing contents and permissions retained.");
        }catch(Exception ex){log.WriteLine("Transfer workspace not ready: "+ex.Message+". Runtime access will fail closed. Review the existing directory with a Windows administrator; setup will not broaden its ACL.");}
    }
    const string SharingShortcutDescription="LinkScope attended desktop sharing (managed by LinkScope Setup)";
    static object ShortcutMember(object obj,string name,System.Reflection.BindingFlags flags,params object[] args){return obj.GetType().InvokeMember(name,flags,null,obj,args);}
    static void ReleaseShortcutObject(object obj){if(obj!=null&&Marshal.IsComObject(obj))Marshal.FinalReleaseComObject(obj);}
    static bool IsManagedSharingShortcut(object shell,string path){
        if(!File.Exists(path))return false;
        RemotePlain(path);if(new FileInfo(path).Length>65536)return false;
        object link=null;try{link=ShortcutMember(shell,"CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,path);return String.Equals(Convert.ToString(ShortcutMember(link,"Description",System.Reflection.BindingFlags.GetProperty)),SharingShortcutDescription,StringComparison.Ordinal);}finally{ReleaseShortcutObject(link);}
    }
    // Publish a visible Start menu launcher only; no automatic sign-in or sharing.
    static void DesktopSharingShortcut(string target,TextWriter log,bool remove){
        object shell=null,link=null;string tmp=null;
        try{
            string folder=Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
            if(String.IsNullOrEmpty(folder)||!Directory.Exists(folder))throw new IOException("Common Start menu is unavailable.");
            RemotePlain(folder);string path=Path.Combine(folder,"LinkScope Desktop Sharing.lnk");
            shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
            if(File.Exists(path)&&!IsManagedSharingShortcut(shell,path))throw new IOException("Unmanaged Start menu shortcut exists; not overwritten.");
            if(remove){if(File.Exists(path))File.Delete(path);log.WriteLine("Managed desktop sharing shortcut removed.");return;}
            RemotePlain(target);tmp=Path.Combine(folder,"LinkScope Sharing-"+Guid.NewGuid().ToString("N")+".lnk");
            link=ShortcutMember(shell,"CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,tmp);
            var set=System.Reflection.BindingFlags.SetProperty;
            ShortcutMember(link,"TargetPath",set,target);ShortcutMember(link,"Arguments",set,"--start-desktop");ShortcutMember(link,"WorkingDirectory",set,Path.GetDirectoryName(target));ShortcutMember(link,"Description",set,SharingShortcutDescription);ShortcutMember(link,"IconLocation",set,target+",0");
            ShortcutMember(link,"Save",System.Reflection.BindingFlags.InvokeMethod);ReleaseShortcutObject(link);link=null;
            if(!IsManagedSharingShortcut(shell,tmp))throw new IOException("Start menu shortcut verification failed.");
            if(File.Exists(path))File.Replace(tmp,path,null);else File.Move(tmp,path);
            log.WriteLine("Start menu: LinkScope Desktop Sharing (start or diagnose the approved Session Agent).");
        }catch(Exception ex){log.WriteLine("Desktop sharing shortcut warning: "+ex.Message);}
        finally{ReleaseShortcutObject(link);ReleaseShortcutObject(shell);if(tmp!=null&&File.Exists(tmp))try{File.Delete(tmp);}catch{}}
    }
    const string ManagedShortcutDescription="LinkScope approved desktop viewing (managed by LinkScope Setup)";
    static string ManagedDirectory {get{return Path.Combine(ProgramFiles,"LinkScope Desktop Sharing");}}
    static string ManagedMarker {get{return Path.Combine(ManagedDirectory,"managed-viewing.sid");}}
    static string ManagedControlMarker {get{return Path.Combine(ManagedDirectory,"managed-control.sid");}}
    static SecurityIdentifier CoreDesktopSid(){return (SecurityIdentifier)new NTAccount("NT SERVICE","LinkScope").Translate(typeof(SecurityIdentifier));}
    static FileSecurity ManagedPolicyAcl(){
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var interactive=new SecurityIdentifier(WellKnownSidType.InteractiveSid,null);
        var acl=new FileSecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(admin);
        foreach(var sid in new[]{admin,system,interactive,CoreDesktopSid()})acl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(admin)||sid.Equals(system)?FileSystemRights.FullControl:FileSystemRights.ReadAndExecute,AccessControlType.Allow));
        return acl;
    }
    static bool IsManagedStartup(object shell,string path){
        if(!File.Exists(path))return false;RemotePlain(path);if(new FileInfo(path).Length>65536)return false;
        object link=null;try{link=ShortcutMember(shell,"CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,path);return String.Equals(Convert.ToString(ShortcutMember(link,"Description",System.Reflection.BindingFlags.GetProperty)),ManagedShortcutDescription,StringComparison.Ordinal);}finally{ReleaseShortcutObject(link);}
    }
    static void ManagedStartup(bool enable,TextWriter log){
        string folder=Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        if(String.IsNullOrEmpty(folder)||!Directory.Exists(folder))throw new IOException("Common Startup folder is unavailable.");
        RemotePlain(folder);string path=Path.Combine(folder,"LinkScope Approved Desktop Viewing.lnk");object shell=null,link=null;string temp=null;
        try{
            shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
            if(File.Exists(path)&&!IsManagedStartup(shell,path))throw new IOException("Unmanaged startup shortcut exists; not overwritten.");
            if(!enable){if(File.Exists(path))File.Delete(path);log.WriteLine("Managed desktop startup removed.");return;}
            string target=Path.Combine(ManagedDirectory,"LinkScope.SessionAgent.exe");RemotePlain(target);
            temp=Path.Combine(folder,"LinkScope Startup-"+Guid.NewGuid().ToString("N")+".lnk");
            link=ShortcutMember(shell,"CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,temp);var set=System.Reflection.BindingFlags.SetProperty;
            ShortcutMember(link,"TargetPath",set,target);ShortcutMember(link,"Arguments",set,"--managed-desktop");ShortcutMember(link,"WorkingDirectory",set,ManagedDirectory);ShortcutMember(link,"Description",set,ManagedShortcutDescription);
            ShortcutMember(link,"Save",System.Reflection.BindingFlags.InvokeMethod);ReleaseShortcutObject(link);link=null;
            if(!IsManagedStartup(shell,temp))throw new IOException("Managed startup verification failed.");
            if(File.Exists(path))File.Replace(temp,path,null);else File.Move(temp,path);
            log.WriteLine("Managed visible agent startup installed; applies only to the explicitly approved account after Windows sign-in.");
        }finally{ReleaseShortcutObject(link);ReleaseShortcutObject(shell);if(temp!=null&&File.Exists(temp))File.Delete(temp);}
    }
    static void RevokeManagedDesktop(TextWriter log){
        if(Directory.Exists(ManagedDirectory)){RemotePlain(ManagedDirectory);if(File.Exists(ManagedMarker)){RemotePlain(ManagedMarker);File.Delete(ManagedMarker);}}
        if(Directory.Exists(ManagedDirectory)&&File.Exists(ManagedControlMarker)){RemotePlain(ManagedControlMarker);File.Delete(ManagedControlMarker);}
        ManagedStartup(false,log);
    }
    static int ConfigureManagedDesktop(TextWriter log){
        RequireAdmin();RemotePlain(ManagedDirectory);RemotePlain(Path.Combine(ManagedDirectory,"LinkScope.SessionAgent.exe"));
        var owner=Directory.GetAccessControl(ManagedDirectory).GetOwner(typeof(SecurityIdentifier));
        if(!owner.Equals(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null))&&!owner.Equals(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null)))throw new IOException("Unexpected desktop agent directory owner.");
        if(File.Exists(ManagedMarker))RemotePlain(ManagedMarker);
        string account;SecurityIdentifier sid;using(var identity=WindowsIdentity.GetCurrent()){account=identity.Name;sid=identity.User;}
        var choice=System.Windows.Forms.MessageBox.Show("Allow unattended access to the unlocked physical console for this Windows account?\r\n\r\n"+account+"\r\n\r\nYes: authorize view-only access and enable the visible agent at Windows sign-in. Only licensed HTTPS administrators with MFA may connect.\r\nNo: revoke existing approval and remove automatic startup.\r\nCancel: leave policy unchanged.\r\n\r\nNo pre-login, locked desktop or automatic Windows logon. Full control requires a second explicit approval.","LinkScope Setup | Unattended desktop",System.Windows.Forms.MessageBoxButtons.YesNoCancel,System.Windows.Forms.MessageBoxIcon.Warning,System.Windows.Forms.MessageBoxDefaultButton.Button3);
        if(choice==System.Windows.Forms.DialogResult.Cancel)return 1602;
        if(choice==System.Windows.Forms.DialogResult.No){RevokeManagedDesktop(log);return 0;}
        if(sid==null||!sid.IsAccountSid())throw new IOException("Only an explicit Windows account SID can be approved.");
        string temp=Path.Combine(ManagedDirectory,"policy-"+Guid.NewGuid().ToString("N")+".tmp");
        try{
            // File is created with the restricted ACL before any policy content is written.
            using(var f=new FileStream(temp,FileMode.CreateNew,FileSystemRights.WriteData,FileShare.None,4096,FileOptions.None,ManagedPolicyAcl())){byte[] data=Encoding.ASCII.GetBytes(sid.Value);f.Write(data,0,data.Length);f.Flush(true);}
            if(File.Exists(ManagedMarker))File.Replace(temp,ManagedMarker,null);else File.Move(temp,ManagedMarker);
            File.SetAccessControl(ManagedMarker,ManagedPolicyAcl());
            try{ManagedStartup(true,log);}catch{File.Delete(ManagedMarker);throw;}
            var controlChoice=System.Windows.Forms.MessageBox.Show("Allow FULL CONTROL (keyboard and mouse) for the approved account?\r\n\r\n"+account+"\r\n\r\nYes: enable separate browser full-control authorization.\r\nNo: keep this account view-only.\r\n\r\nInput never bypasses secure desktop or Windows integrity restrictions.","LinkScope Setup | Desktop control",System.Windows.Forms.MessageBoxButtons.YesNoCancel,System.Windows.Forms.MessageBoxIcon.Warning,System.Windows.Forms.MessageBoxDefaultButton.Button3);
            if(controlChoice==System.Windows.Forms.DialogResult.Cancel){
                if(File.Exists(ManagedControlMarker)){File.Delete(ManagedControlMarker);}
            }else if(controlChoice==System.Windows.Forms.DialogResult.Yes){
                string controlTemp=Path.Combine(ManagedDirectory,"control-policy-"+Guid.NewGuid().ToString("N")+".tmp");
                try{
                    using(var f=new FileStream(controlTemp,FileMode.CreateNew,FileSystemRights.WriteData,FileShare.None,4096,FileOptions.None,ManagedPolicyAcl())){byte[] data=Encoding.ASCII.GetBytes(sid.Value);f.Write(data,0,data.Length);f.Flush(true);}
                    if(File.Exists(ManagedControlMarker))File.Replace(controlTemp,ManagedControlMarker,null);else File.Move(controlTemp,ManagedControlMarker);
                    File.SetAccessControl(ManagedControlMarker,ManagedPolicyAcl());
                }finally{if(File.Exists(controlTemp))File.Delete(controlTemp);}
            }else if(File.Exists(ManagedControlMarker)){File.Delete(ManagedControlMarker);}
            log.WriteLine("Approved unattended desktop viewing for explicit Windows account SID "+sid.Value+". Full control effective="+(controlChoice==System.Windows.Forms.DialogResult.Yes).ToString()+". Pre-login access remains unsupported.");
            System.Windows.Forms.MessageBox.Show("Unattended desktop viewing was approved for "+account+". The visible agent can start in this signed-in account. Open LinkScope Desktop Sharing from Start to check or start it manually.","LinkScope Setup",System.Windows.Forms.MessageBoxButtons.OK,System.Windows.Forms.MessageBoxIcon.Information);
            return 0;
        }finally{if(File.Exists(temp))File.Delete(temp);}
    }
    const string FfmpegArchive = "ffmpeg-9.1-essentials_build.zip";
    const string FfmpegArchiveSha256 = "B9BBBB3ACECE000CBEEC994F856649354E52C773807841E78908374B24D658FD";

    static void ExtractDesktopFfmpeg(string archivePath, string destination) {
        RemotePlain(archivePath);
        using(var input=new FileStream(archivePath,FileMode.Open,FileAccess.Read,FileShare.Read))
        using(var sha=SHA256.Create()){
            string hash=BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");
            if(!String.Equals(hash,FfmpegArchiveSha256,StringComparison.Ordinal))
                throw new IOException("FFmpeg package SHA-256 does not match the expected release.");
            input.Position=0;
            using(var zip=new ZipArchive(input,ZipArchiveMode.Read)){
                var binary=zip.GetEntry("ffmpeg-9.1-essentials_build/bin/ffmpeg.exe");
                if(binary==null||binary.Length<=0||binary.Length>200L*1024*1024)
                    throw new IOException("FFmpeg executable is missing from the release archive.");
                using(var source=binary.Open())
                using(var output=new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    source.CopyTo(output);
            }
        }
    }

    static void InstallDesktopFfmpeg(string directory,FileSecurity fileAcl,TextWriter log) {
        string target=Path.Combine(directory,"ffmpeg.exe");
        string temporary=Path.Combine(directory,"ffmpeg-"+Guid.NewGuid().ToString("N")+".tmp");
        try{
            if(File.Exists(target)||File.Exists(Path.Combine(Environment.SystemDirectory,"ffmpeg.exe"))){
                log.WriteLine("Using existing FFmpeg for desktop video.");
                return;
            }
            string archive=Path.Combine(Path.GetDirectoryName(Self),"deploy",FfmpegArchive);
            if(!File.Exists(archive)){
                log.WriteLine("Desktop video uses JPEG until the FFmpeg package is available. Expected deploy\\"+FfmpegArchive);
                return;
            }
            ExtractDesktopFfmpeg(archive,temporary);
            File.SetAccessControl(temporary,fileAcl);
            File.Move(temporary,target);
            log.WriteLine("Installed verified FFmpeg 9.1 for H.264 and VP8 desktop video.");
        }catch(IOException ex){log.WriteLine("FFmpeg installation skipped: "+ex.Message);}
        catch(UnauthorizedAccessException ex){log.WriteLine("FFmpeg installation skipped: "+ex.Message);}
        finally{
            try{if(File.Exists(temporary))File.Delete(temporary);}
            catch(IOException){}catch(UnauthorizedAccessException){}
        }
    }

    // Install the separate GUI-subsystem agent without exposing the restricted service directory.
    static void ProvisionDesktopAgent(string payload,TextWriter log) {
        string dir=Path.Combine(ProgramFiles,"LinkScope Desktop Sharing"), target=Path.Combine(dir,"LinkScope.SessionAgent.exe");
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var interactive=new SecurityIdentifier(WellKnownSidType.InteractiveSid,null);
        var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(admin);
        foreach(var sid in new[]{admin,system,interactive,CoreDesktopSid()})acl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(admin)||sid.Equals(system)?FileSystemRights.FullControl:FileSystemRights.ReadAndExecute,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        RemotePlain(ProgramFiles);
        if(Directory.Exists(dir)){RemotePlain(dir);var owner=Directory.GetAccessControl(dir).GetOwner(typeof(SecurityIdentifier));if(!owner.Equals(admin)&&!owner.Equals(system))throw new IOException("Unexpected Desktop Sharing directory owner.");}
        Directory.CreateDirectory(dir,acl);RemotePlain(dir);Directory.SetAccessControl(dir,acl);
        var fileAcl=new FileSecurity();fileAcl.SetAccessRuleProtection(true,false);fileAcl.SetOwner(admin);
        foreach(var sid in new[]{admin,system,interactive,CoreDesktopSid()})fileAcl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(admin)||sid.Equals(system)?FileSystemRights.FullControl:FileSystemRights.ReadAndExecute,AccessControlType.Allow));
        if(File.Exists(target)){RemotePlain(target);var owner=File.GetAccessControl(target).GetOwner(typeof(SecurityIdentifier));if(!owner.Equals(admin)&&!owner.Equals(system))throw new IOException("Unexpected Desktop Sharing executable owner.");File.SetAccessControl(target,fileAcl);}
        string temporary=Path.Combine(dir,"agent-"+Guid.NewGuid().ToString("N")+".tmp");
        try{
            File.Copy(payload,temporary,false);File.SetAccessControl(temporary,fileAcl);
            using(var sha=SHA256.Create())using(var a=File.OpenRead(payload))using(var b=File.OpenRead(temporary))if(!sha.ComputeHash(a).SequenceEqual(sha.ComputeHash(b)))throw new IOException("Desktop agent payload hash mismatch.");
            if(File.Exists(target))File.Replace(temporary,target,null);else File.Move(temporary,target);
            File.SetAccessControl(target,fileAcl);
            InstallDesktopFfmpeg(dir,fileAcl,log);
            DesktopSharingShortcut(target,log,false);
            log.WriteLine("Desktop agent installed. Managed startup requires separate local administrator approval; existing policy is retained.");
        }finally{if(File.Exists(temporary))File.Delete(temporary);}
    }
    static void InstallRemote(string stage,TextWriter log,bool installDesktop) {
        RemoteStep(log,"validate core and existing service registration");
        bool existed=RemoteRegistered(), created=false, replaced=false, newBinary=false;
        string installedCore=Path.Combine(ProgramFiles,"LinkScope","LinkScope.exe");
        RemotePlain(installedCore);
        using(var sha=SHA256.Create())using(var a=File.OpenRead(Path.Combine(stage,"LinkScope.exe")))using(var b=File.OpenRead(installedCore))if(!sha.ComputeHash(a).SequenceEqual(sha.ComputeHash(b)))throw new IOException("Installed core differs from setup payload; use Upgrade automatically first.");
        RemoteStep(log,"extract embedded service and validate installation directory");
        string payload=Path.Combine(stage,"LinkScope.RemoteService.exe"), backup=Path.Combine(stage,"remote-previous.exe");
        using(var input=Resource("LinkScope.RemoteService.exe"))using(var output=new FileStream(payload,FileMode.CreateNew,FileAccess.Write,FileShare.None))input.CopyTo(output);
        RemotePlain(ProgramFiles);
        var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);acl.SetOwner(admin);
        foreach(var sid in new[]{admin,system,RemoteSid()})acl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(RemoteSid())?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        if(Directory.Exists(RemoteDir)) {
            RemotePlain(RemoteDir);var owner=Directory.GetAccessControl(RemoteDir).GetOwner(typeof(SecurityIdentifier));
            if(!owner.Equals(admin)&&!owner.Equals(system))throw new IOException("Unexpected Remote Management directory owner.");
        }
        Directory.CreateDirectory(RemoteDir,acl);RemotePlain(RemoteDir);Directory.SetAccessControl(RemoteDir,acl);
        if(File.Exists(RemoteExe)) {
            RemotePlain(RemoteExe);var owner=File.GetAccessControl(RemoteExe).GetOwner(typeof(SecurityIdentifier));
            using(var identity=WindowsIdentity.GetCurrent())if(!owner.Equals(admin)&&!owner.Equals(system)&&!owner.Equals(identity.User))throw new IOException("Unexpected Remote Management executable owner.");
        }
        bool wasRunning=false;if(existed)using(var svc=new ServiceController(RemoteName))wasRunning=svc.Status==ServiceControllerStatus.Running;
        try {
            RemoteStep(log,"stop previous service and deploy verified executable");
            StopRemote();
            // File.Copy into the secured directory ensures the installed file inherits only the restricted directory ACL.
            if(File.Exists(RemoteExe)){File.Copy(RemoteExe,backup);File.Delete(RemoteExe);replaced=true;}
            newBinary=true;File.Copy(payload,RemoteExe,false);
            var fileAcl=new FileSecurity();fileAcl.SetAccessRuleProtection(true,false);fileAcl.SetOwner(admin);
            foreach(var sid in new[]{admin,system,RemoteSid()})fileAcl.AddAccessRule(new FileSystemAccessRule(sid,sid.Equals(RemoteSid())?FileSystemRights.ReadAndExecute:FileSystemRights.FullControl,AccessControlType.Allow));
            File.SetAccessControl(RemoteExe,fileAcl);
            using(var sha=SHA256.Create())using(var a=File.OpenRead(payload))using(var b=File.OpenRead(RemoteExe))if(!sha.ComputeHash(a).SequenceEqual(sha.ComputeHash(b)))throw new IOException("Remote binary hash mismatch.");
            RemoteStep(log,"register Application event source");
            if(!EventLog.SourceExists(RemoteSource))EventLog.CreateEventSource(RemoteSource,"Application");
            else if(EventLog.LogNameFromSourceName(RemoteSource,".")!="Application")throw new IOException("Unexpected Remote Management event source.");
            if(!existed){RemoteStep(log,"create Windows service");CreateRemoteService(log);created=true;}
            if(!RemoteRegistered())throw new IOException("SCM registration could not be verified.");
            RemoteStep(log,"apply service SID and narrowly scoped license permissions");
            RemoteSc(log,"sidtype",RemoteName,"unrestricted");
            RemoteLicenseAccess(true);
            ProvisionTransferWorkspace(log);
            RemoteStep(log,"enable and verify fixed-drive browsing policy");
            ProvisionFileManagerPolicy(log);
            RemoteStep(log,"start and verify service");
            using(var svc=new ServiceController(RemoteName)){
                svc.Start();var elapsed=Stopwatch.StartNew();
                do {svc.Refresh();if(svc.Status==ServiceControllerStatus.Running)break;
                    if(svc.Status==ServiceControllerStatus.Stopped)throw new IOException("Remote service stopped during startup. Check Service Control Manager and Application events.");
                    System.Threading.Thread.Sleep(250);
                }while(elapsed.Elapsed<TimeSpan.FromSeconds(30));
                if(svc.Status!=ServiceControllerStatus.Running)throw new IOException("Remote service did not reach Running within 30 seconds.");
            }
            // Upgrade existing V87 pilot's manual startup only after successful start.
            RemoteSc(log,"config",RemoteName,"start=","auto");
            log.WriteLine("Remote Management foundation installed and running; no new network listener; fixed-drive browsing is read-only and requires license and MFA; restricted workspace write policy is enabled. License validity is checked separately.");
            if(installDesktop){
                RemoteStep(log,"install managed desktop viewing agent");
                string agentPayload=Path.Combine(stage,"LinkScope.SessionAgent.exe");
                using(var input=Resource("LinkScope.SessionAgent.exe"))using(var output=new FileStream(agentPayload,FileMode.CreateNew,FileAccess.Write,FileShare.None))input.CopyTo(output);
                ProvisionDesktopAgent(agentPayload,log);
            }
            try{if(File.Exists(backup))File.Delete(backup);}catch(IOException cleanup){log.WriteLine("Remote backup cleanup deferred: "+cleanup.Message);}
        } catch(Exception failure) {
            log.WriteLine("Remote installation failure before rollback: "+failure);log.Flush();
            try{if(existed||created)RemoteSc(log,"queryex",RemoteName);}catch(Exception query){log.WriteLine("SCM query failed: "+query.Message);}
            try {
                StopRemote();if(created)RemoteSc(log,"delete",RemoteName);
                if(newBinary&&File.Exists(RemoteExe))File.Delete(RemoteExe);
                if(replaced)File.Copy(backup,RemoteExe,false);
                if(created)RemoteLicenseAccess(false);
                if(existed&&wasRunning)using(var svc=new ServiceController(RemoteName)){svc.Start();svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));}
                if(File.Exists(backup))File.Delete(backup);
            }catch(Exception rollback){log.WriteLine("Remote rollback incomplete: "+rollback.Message+"; previous binary (if staged) retained at "+backup);}

            throw;
        }
    }
    static void RemoveRemote(TextWriter log) {
        RevokeManagedDesktop(log);
        if(RemoteRegistered()){StopRemote();RemoteSc(log,"delete",RemoteName);}
        RemoteLicenseAccess(false);
        DesktopSharingShortcut(null,log,true);
        log.WriteLine("Remote Management service removed; license and event history retained, installed binaries retained like core uninstall.");
    }
}
