using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Linq;
using System.Text;
using Microsoft.Win32;
using LinkScope.Licensing;

namespace LinkScope {
    public sealed class ActivationInput {
        public string action {get;set;} public string token {get;set;}
        public string currentPassword {get;set;} public string otp {get;set;}
    }
    // No existing protection engine depends on this class. Future remote operations
    // must independently require a valid license and session authorization.
    internal static class ProductActivation {
        static readonly string PathName=Path.Combine(Config.SettingsDir,"remote-license.json");
        static readonly object Gate=new object();
        static bool Configured {get{return !string.IsNullOrEmpty(LicenseTrust.Modulus)&&!string.IsNullOrEmpty(LicenseTrust.Exponent);}}
        static string Machine(){using(var root=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))using(var key=root.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography",false)){
            if(key==null)throw new InvalidOperationException("Machine identity unavailable.");return LicenseFormat.HashMachine(key.GetValue("MachineGuid") as string);
        }}
        static LicenseClaims Validate(string token,string machine){
            if(!Configured)throw new InvalidOperationException("Publisher verification key is not configured in this build.");
            using(var rsa=LicenseFormat.NewRsa()){
                rsa.ImportParameters(new RSAParameters{Modulus=Convert.FromBase64String(LicenseTrust.Modulus),Exponent=Convert.FromBase64String(LicenseTrust.Exponent)});
                return LicenseFormat.Verify(token,rsa,machine,DateTime.UtcNow);
            }
        }
        static string ReadToken(){
            if(!File.Exists(PathName))return null;
            if((File.GetAttributes(PathName)&FileAttributes.ReparsePoint)!=0)throw new IOException("Invalid license storage.");
            using(var f=new FileStream(PathName,FileMode.Open,FileAccess.Read,FileShare.Read)){
                if(f.Length>8192)throw new IOException("Invalid license storage.");
                using(var reader=new StreamReader(f,new UTF8Encoding(false,true)))return Config.Json().Deserialize<string>(reader.ReadToEnd());
            }
        }
        static object Result(string machine,string state,string message,LicenseClaims c){
            return new {machineId=machine,state=state,message=message,trustConfigured=Configured,licenseId=c==null?null:c.Id,customer=c==null?null:c.Customer,expiresUtc=c==null?null:c.Expires.ToString("o"),remoteDesktop=c!=null&&(c.Features&1)!=0,fileManager=c!=null&&(c.Features&2)!=0,maxConcurrentSessions=c==null?0:c.Sessions,remoteModuleInstalled=false,fileExchangeImplemented=true};
        }
        internal static object Status(){lock(Gate){
            string machine=null;
            try{
                machine=Machine();if(!Configured)return Result(machine,"unconfigured","Publisher verification key is not configured in this build.",null);
                string token=ReadToken();if(token==null)return Result(machine,"inactive","No activation license installed.",null);
                return Result(machine,"valid","License verified. Read-only File Manager requires an authorized transport (HTTPS in production), administrator MFA and a running Remote Management service. Remote Desktop is not implemented yet.",Validate(token,machine));
            }catch(InvalidOperationException ex){return Result(machine,"invalid",ex.Message,null);}
            catch(Exception){return Result(machine,"unverified","License or machine identity could not be verified.",null);}
        }}
        // Grant only the remote service SID access to the signed license, never to other settings.
        static void SaveLicense(string token){
            string temp=Path.Combine(Config.SettingsDir,Guid.NewGuid().ToString("N")+".tmp");
            try {
                using(var stream=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                using(var writer=new StreamWriter(stream,new UTF8Encoding(false)))writer.Write(Config.Json().Serialize(token));
                SecurityIdentifier sid;
                using(var sha=SHA1.Create()){
                    var hash=sha.ComputeHash(Encoding.Unicode.GetBytes("LINKSCOPEREMOTE"));
                    sid=new SecurityIdentifier("S-1-5-80-"+string.Join("-",Enumerable.Range(0,5).Select(i=>BitConverter.ToUInt32(hash,i*4).ToString(System.Globalization.CultureInfo.InvariantCulture))));
                }
                var acl=File.GetAccessControl(temp);acl.SetAccessRule(new FileSystemAccessRule(sid,FileSystemRights.Read,AccessControlType.Allow));File.SetAccessControl(temp,acl);
                // Existing license DACL is retained by File.Replace; Setup provisions the read ACE on upgrades.
                if(File.Exists(PathName))File.Replace(temp,PathName,null);else File.Move(temp,PathName);
            }finally{if(File.Exists(temp))File.Delete(temp);}
        }
        internal static object Activate(string token){lock(Gate){
            LicenseClaims claims;string machine;
            try{machine=Machine();claims=Validate((token??"").Trim(),machine);}
            catch(InvalidOperationException ex){throw new HttpError(400,ex.Message);}
            catch(Exception){throw new HttpError(400,"License verification failed. Check the activation key and publisher build.");}
            // Inherited restricted settings ACL; atomic replacement preserves the previous license on invalid input.
            if(File.Exists(PathName)&&(File.GetAttributes(PathName)&FileAttributes.ReparsePoint)!=0)throw new HttpError(409,"Invalid license storage.");
            SaveLicense(token.Trim());
            return Result(machine,"valid","License verified. Read-only File Manager requires an authorized transport (HTTPS in production), administrator MFA and a running Remote Management service. Remote Desktop is not implemented yet.",claims);
        }}
        internal static int VerifiedFeatures(){lock(Gate){
            try{return Validate(ReadToken(),Machine()).Features&3;}catch(Exception){return 0;}
        }}
        internal static bool Allows(int feature){lock(Gate){
            if(feature!=1&&feature!=2)return false;
            try{var c=Validate(ReadToken(),Machine());return (c.Features&feature)==feature;}catch(Exception){return false;}
        }}
    }
}
