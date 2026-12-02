using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace LinkScope.Desktop {
    // Shared local IPC framing. Secrets and credentials never cross HTTP.
    internal static class DesktopProtocol {
        internal const int MaxFrame = 2 * 1024 * 1024;
        internal const int VideoHeader = 15;
        internal static bool ValidFrame(byte[] frame, byte requestedCodec) {
            int n = frame.Length;
            if (n >= 4 && frame[0] == 255 && frame[1] == 216 && frame[n-2] == 255 && frame[n-1] == 217) return true;
            return requestedCodec >= 1 && requestedCodec <= 2 && n > VideoHeader &&
                   frame[0] == 76 && frame[1] == 83 && frame[2] == 86 && frame[3] == 1 &&
                   frame[4] == requestedCodec && frame[5] <= 1;
        }
        internal const int MaxInput = 256 * 1024;
        internal const int MaxClipboardBytes = 128 * 1024;
        internal const string Prefix = "LinkScope.Desktop.Attended.v1.";
        internal static byte[] Random(int size) { var b = new byte[size]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
        internal static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
        internal static bool IsHex(string s, int n) { if (s == null || s.Length != n) return false; foreach (char c in s) if (!(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')) return false; return true; }
        internal static byte[] Unhex(string s) { var b = new byte[s.Length / 2]; for (int i=0;i<b.Length;i++) b[i]=Convert.ToByte(s.Substring(i*2,2),16); return b; }
        internal static byte[] Mac(byte[] secret, string domain, byte[] request, byte[] body) {
            using(var h=new HMACSHA256(secret)) {
                var prefix=Encoding.ASCII.GetBytes(domain); h.TransformBlock(prefix,0,prefix.Length,prefix,0);
                h.TransformBlock(request,0,request.Length,request,0); h.TransformFinalBlock(body,0,body.Length); return h.Hash;
            }
        }
        internal static bool Equal(byte[] a, byte[] b) { if(a==null||b==null||a.Length!=b.Length)return false; int d=0; for(int i=0;i<a.Length;i++)d|=a[i]^b[i];return d==0; }
        internal static byte[] Read(Stream s,int n) { var b=new byte[n]; int p=0; while(p<n){int k=s.Read(b,p,n-p);if(k<=0)throw new EndOfStreamException();p+=k;}return b; }
        internal static void Write(Stream s,byte[] b){s.Write(b,0,b.Length);}
    }
    internal sealed class DesktopReplayWindow {
        long highest; ulong seen;
        internal bool Accept(long sequence){
            if(sequence<=0)return false;
            if(sequence>highest){
                long delta=sequence-highest;
                seen=delta>=64?1UL:(seen<<(int)delta)|1UL;highest=sequence;return true;
            }
            long offset=highest-sequence;if(offset>=64)return false;
            ulong bit=1UL<<(int)offset;if((seen&bit)!=0)return false;seen|=bit;return true;
        }
    }
}
