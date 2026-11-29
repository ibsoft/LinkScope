using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text;

namespace LinkScope.Desktop {
    // Opt-in is local administrator policy, scoped to a single Windows account.
    // Never use this policy to grant access to Winlogon, secure desktops or Session 0.
    internal static class DesktopPolicy {
        internal const string Marker = "managed-viewing.sid";
        internal const string ControlMarker = "managed-control.sid";
        internal const string Rendezvous = "LinkScope.Desktop.Managed.v1.";
        internal static string DirectoryPath { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "LinkScope Desktop Sharing"); } }
        internal static string AgentPath { get { return Path.Combine(DirectoryPath,"LinkScope.SessionAgent.exe"); } }
        static readonly SecurityIdentifier Admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        static readonly SecurityIdentifier SystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        static bool Protected(FileSystemSecurity acl) {
            var owner=acl.GetOwner(typeof(SecurityIdentifier));
            if(!acl.AreAccessRulesProtected || (!Admin.Equals(owner)&&!SystemSid.Equals(owner)))return false;
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                if(Admin.Equals(rule.IdentityReference)||SystemSid.Equals(rule.IdentityReference))continue;
                if(rule.AccessControlType==AccessControlType.Allow && (rule.FileSystemRights&~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))!=0)return false;
            }
            return true;
        }
        internal static SecurityIdentifier ReadAccount() {
            try {
                string dir=DirectoryPath, path=Path.Combine(dir,Marker);
                for(var d=new DirectoryInfo(dir);d!=null;d=d.Parent)if((d.Attributes&FileAttributes.ReparsePoint)!=0)return null;
                if(!Protected(System.IO.Directory.GetAccessControl(dir))||(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0||!Protected(File.GetAccessControl(path)))return null;
                using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete)){
                    if(f.Length<5||f.Length>180)return null;
                    var sid=new SecurityIdentifier(Encoding.ASCII.GetString(DesktopProtocol.Read(f,(int)f.Length)));
                    return sid.IsAccountSid()?sid:null;
                }
            }catch{return null;}
        }
        internal static bool EnabledForCurrentUser(){using(var id=WindowsIdentity.GetCurrent()){var account=ReadAccount();return account!=null&&account.Equals(id.User);}}
        internal static SecurityIdentifier ReadControlAccount() {
            try {
                string dir=DirectoryPath, path=Path.Combine(dir,ControlMarker);
                for(var d=new DirectoryInfo(dir);d!=null;d=d.Parent)if((d.Attributes&FileAttributes.ReparsePoint)!=0)return null;
                if(!Protected(System.IO.Directory.GetAccessControl(dir))||(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0||!Protected(File.GetAccessControl(path)))return null;
                using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read|FileShare.Delete)){
                    if(f.Length<5||f.Length>180)return null;
                    var sid=new SecurityIdentifier(Encoding.ASCII.GetString(DesktopProtocol.Read(f,(int)f.Length)));
                    return sid.IsAccountSid()?sid:null;
                }
            }catch{return null;}
        }
        internal static bool ControlEnabledForCurrentUser(){using(var id=WindowsIdentity.GetCurrent()){var account=ReadControlAccount();return account!=null&&account.Equals(id.User);}}
        internal static bool TrustedAgentFile(){try{return (File.GetAttributes(AgentPath)&FileAttributes.ReparsePoint)==0&&Protected(File.GetAccessControl(AgentPath));}catch{return false;}}
        [DllImport("kernel32.dll")] internal static extern uint WTSGetActiveConsoleSessionId();
    }
}
