using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LinkScope.Licensing {
    // Shared wire format; no private key or machine-specific storage in this file.
    internal sealed class LicenseClaims {
        internal string Id, Machine, Customer;
        internal DateTime Issued, Expires;
        internal int Features, Sessions;
    }
    internal static class LicenseFormat {
        internal const int MaxTokenLength=4096;
        internal const string SignatureAlgorithm="SHA256"; // RSA PKCS#1 v1.5 with SHA-256
        static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        internal static RSACryptoServiceProvider NewRsa(){
            var rsa=new RSACryptoServiceProvider(3072,new CspParameters(24){Flags=CspProviderFlags.CreateEphemeralKey});
            rsa.PersistKeyInCsp=false;return rsa;
        }
        internal static string HashMachine(string guid){
            Guid g;if(!Guid.TryParse(guid,out g)||g==Guid.Empty)throw new FormatException("Machine identity unavailable.");
            using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(Utf8.GetBytes("LinkScope.Remote.Machine.v1\n"+g.ToString("D")))).Replace("-","").ToLowerInvariant();
        }
        static DateTime ParseDate(string s){return DateTime.ParseExact(s,"yyyy-MM-dd",Inv,DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal);}
        static string Date(DateTime d){return d.ToString("yyyy-MM-dd",Inv);}
        static byte[] Base64(string s,int max){
            if(string.IsNullOrEmpty(s)||s.Length>max)throw new FormatException("Invalid encoding.");
            var b=Convert.FromBase64String(s);if(Convert.ToBase64String(b)!=s)throw new FormatException("Noncanonical encoding.");return b;
        }
        internal static byte[] Encode(LicenseClaims c){
            if(c==null||!Regex.IsMatch(c.Id??"",@"\A[0-9a-f]{32}\z")||!Regex.IsMatch(c.Machine??"",@"\A[0-9a-f]{64}\z")||string.IsNullOrWhiteSpace(c.Customer)||c.Customer.Length>120||c.Features<1||c.Features>3||c.Sessions<1||c.Sessions>16||c.Issued.Kind!=DateTimeKind.Utc||c.Expires.Kind!=DateTimeKind.Utc||c.Issued.TimeOfDay!=TimeSpan.Zero||c.Expires.TimeOfDay!=TimeSpan.Zero||c.Expires<=c.Issued)throw new FormatException("Invalid license claims.");
            foreach(char ch in c.Customer)if(char.IsControl(ch))throw new FormatException("Invalid customer name.");
            return Utf8.GetBytes(string.Join("\n",new[]{"LinkScope.Remote.License.v1",c.Id,c.Machine,Convert.ToBase64String(Utf8.GetBytes(c.Customer)),Date(c.Issued),Date(c.Expires),c.Features.ToString(Inv),c.Sessions.ToString(Inv)}));
        }
        internal static string Sign(LicenseClaims claims,RSACryptoServiceProvider rsa){
            if(rsa.KeySize!=3072||rsa.PublicOnly)throw new CryptographicException("A 3072-bit private key is required.");
            byte[] data=Encode(claims);return "LS1."+Convert.ToBase64String(data)+"."+Convert.ToBase64String(rsa.SignData(data,SignatureAlgorithm));
        }
        internal static LicenseClaims Verify(string token,RSACryptoServiceProvider rsa,string machine,DateTime nowUtc){
            if(string.IsNullOrEmpty(token)||token.Length>MaxTokenLength||rsa.KeySize!=3072||nowUtc.Kind!=DateTimeKind.Utc)throw new FormatException("Invalid license.");
            string[] t=token.Split('.');if(t.Length!=3||t[0]!="LS1")throw new FormatException("Invalid license format.");
            byte[] data=Base64(t[1],3000),sig=Base64(t[2],512);
            if(sig.Length!=384||!rsa.VerifyData(data,SignatureAlgorithm,sig))throw new CryptographicException("License signature is invalid.");
            string[] f=Utf8.GetString(data).Split('\n');if(f.Length!=8||f[0]!="LinkScope.Remote.License.v1")throw new FormatException("Invalid product or license version.");
            var c=new LicenseClaims{Id=f[1],Machine=f[2],Customer=Utf8.GetString(Base64(f[3],640)),Issued=ParseDate(f[4]),Expires=ParseDate(f[5]),Features=int.Parse(f[6],NumberStyles.None,Inv),Sessions=int.Parse(f[7],NumberStyles.None,Inv)};
            if(Convert.ToBase64String(Encode(c))!=t[1])throw new FormatException("Noncanonical license claims.");
            if(!string.Equals(c.Machine,machine,StringComparison.Ordinal))throw new InvalidOperationException("License belongs to another machine.");
            if(nowUtc<c.Issued)throw new InvalidOperationException("License is not yet valid.");
            if(nowUtc>=c.Expires)throw new InvalidOperationException("License has expired.");
            return c;
        }
    }
}
