using System;
using System.Diagnostics;
using System.Text;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Win32.SafeHandles;
using LinkScope.Desktop;

namespace LinkScope {
    public sealed class DesktopInput { public string action{get;set;} public string invitation{get;set;} public string lease{get;set;} public long sequence{get;set;} public int width{get;set;} public int quality{get;set;} public int monitor{get;set;} public int targetFps{get;set;} public string codec{get;set;} public bool gpu{get;set;} public int bandwidthKbps{get;set;} public bool adaptive{get;set;} public bool control{get;set;} public string kind{get;set;} public string inputAction{get;set;} public int x{get;set;} public int y{get;set;} public int key{get;set;} public int wheel{get;set;} public string button{get;set;} public string text{get;set;} public DesktopInput[] events{get;set;} }
    public sealed class DesktopMonitor { public int index{get;set;} public bool primary{get;set;} public int width{get;set;} public int height{get;set;} }
    internal static class DesktopViewer {
        static readonly SemaphoreSlim Slot=new SemaphoreSlim(1,1);
        sealed class Share { internal Session Owner; internal string Id,Lease; internal byte[] Secret; internal Stopwatch Age=Stopwatch.StartNew(); internal long Last,LastFrame,MaxAge; internal ulong FrameSequence,InputSequence; internal readonly object FrameGate=new object(); internal readonly DesktopReplayWindow Replay=new DesktopReplayWindow(); internal bool Managed,Control,InputAudited; internal uint AgentPid,ConsoleId; internal DesktopInput StreamProfile; internal object StreamOwner;
            internal void NoteInput(Action started){if(!InputAudited&&started!=null){started();InputAudited=true;}}
        }
        static Share current;
        static readonly Timer CleanupTimer=new Timer(delegate{
            if(!Slot.Wait(0))return;
            try{RemoveExpiredShare();}finally{Slot.Release();}
        },null,1000,1000);
        static void ClearShare(){var old=current;current=null;if(old!=null)Array.Clear(old.Secret,0,old.Secret.Length);}
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool ProcessIdToSessionId(uint pid,out uint session);
        // A console session ID is not proof of logon, unlock, agent readiness or permission to capture.
        [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
        [DllImport("wtsapi32.dll", SetLastError=true, ExactSpelling=true)] static extern bool WTSQuerySessionInformationW(IntPtr server,uint session,int info,out IntPtr buffer,out int bytes);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr buffer);
        static string ConsoleReadiness(){
            try {
                uint id=WTSGetActiveConsoleSessionId();
                if(id==UInt32.MaxValue||id==0)return "no-console";
                IntPtr buffer;int bytes;
                // WTSConnectState (8): WTSActive=0. Other states are not capture-ready.
                if(!WTSQuerySessionInformationW(IntPtr.Zero,id,8,out buffer,out bytes))return "unknown";
                int state;
                try{if(buffer==IntPtr.Zero||bytes<4)return "unknown";state=Marshal.ReadInt32(buffer);}finally{if(buffer!=IntPtr.Zero)WTSFreeMemory(buffer);}
                if(state!=0)return "inactive-console";
                // WTSUserName (5). Do not expose the username to the browser or audit log.
                if(!WTSQuerySessionInformationW(IntPtr.Zero,id,5,out buffer,out bytes))return "unknown";
                bool loggedOn;
                try{if(buffer==IntPtr.Zero||bytes<2||bytes>65536||bytes%2!=0)return "unknown";loggedOn=!String.IsNullOrWhiteSpace(Marshal.PtrToStringUni(buffer,bytes/2).TrimEnd('\0'));}finally{if(buffer!=IntPtr.Zero)WTSFreeMemory(buffer);}
                if(WTSGetActiveConsoleSessionId()!=id)return "unknown";
                return loggedOn?"user-present":"no-user";
            }catch{return "unknown";}
        }
        [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint rights,bool inherit,uint pid);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder name,ref int length);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
        static bool VerifyManagedAgent(uint pid,uint console){
            // No fallback on access-denied. The core service remains restricted.
            var account=DesktopPolicy.ReadAccount();if(account==null||!DesktopPolicy.TrustedAgentFile()||console==0||console==UInt32.MaxValue||WTSGetActiveConsoleSessionId()!=console)return false;
            uint actual;if(!ProcessIdToSessionId(pid,out actual)||actual!=console)return false;
            IntPtr process=OpenProcess(0x1000,false,pid);if(process==IntPtr.Zero)return false;
            try{
                var path=new StringBuilder(32768);int n=path.Capacity;
                if(!QueryFullProcessImageNameW(process,0,path,ref n)||!String.Equals(path.ToString(),DesktopPolicy.AgentPath,StringComparison.OrdinalIgnoreCase))return false;
                IntPtr token;if(!OpenProcessToken(process,8,out token))return false;
                try{using(var identity=new WindowsIdentity(token)){return account.Equals(identity.User)&&WTSGetActiveConsoleSessionId()==console;}}finally{CloseHandle(token);}
            }catch{return false;}finally{CloseHandle(process);}
        }
        // Status never creates a capture lease. Only a licensed HTTPS connect requests an invitation.
        static byte[] ManagedRendezvous(bool connect,out uint pid,out uint console,out bool available,bool getMonitors=false,int minutes=60){
            pid=0;console=WTSGetActiveConsoleSessionId();available=false;
            if(console==0||console==UInt32.MaxValue||DesktopPolicy.ReadAccount()==null||ConsoleReadiness()!="user-present")throw new HttpError(503,"No approved, signed-in Windows console is available.");
            try{using(var pipe=new NamedPipeClientStream(".",DesktopPolicy.Rendezvous+console.ToString(System.Globalization.CultureInfo.InvariantCulture),PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None)){
                pipe.Connect(900);
                if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out pid)||!VerifyManagedAgent(pid,console))throw new IOException();
                using(var deadline=new Timer(delegate{try{pipe.Dispose();}catch{}},null,2500,Timeout.Infinite)){
                    pipe.WriteByte((byte)(connect?1:getMonitors?2:0));if(connect)DesktopProtocol.Write(pipe,BitConverter.GetBytes(minutes));pipe.Flush();int result=pipe.ReadByte();
                    if(getMonitors){
                        if(result!=1)throw new IOException();
                        int size=BitConverter.ToInt32(DesktopProtocol.Read(pipe,4),0);
                        if(size<2||size>16384)throw new IOException();
                        available=true;return DesktopProtocol.Read(pipe,size);
                    }
                    if(!connect){if(result!=1&&result!=2)throw new IOException();available=result==1;return null;}
                    if(result!=1)throw new IOException();
                    byte[] invitation=DesktopProtocol.Read(pipe,48);
                    if(!VerifyManagedAgent(pid,console)){Array.Clear(invitation,0,invitation.Length);throw new IOException();}
                    available=true;return invitation;
                }
            }}catch{throw new HttpError(503,"Approved desktop agent unavailable. Check that the approved Windows account is signed in, unlocked and its managed agent is running.");}
        }
        static bool Expired(Share s){return s.Age.ElapsedMilliseconds>=s.MaxAge||s.Age.ElapsedMilliseconds-s.Last>15000;}
        static DesktopMonitor[] ManagedMonitors(){
            uint pid,console;bool available;byte[] data;
            try{data=ManagedRendezvous(false,out pid,out console,out available,true);}
            catch(HttpError){throw new HttpError(503,"Could not enumerate monitors. Update the desktop agent and check that the approved console is unlocked.");}
            DesktopMonitor[] monitors;
            try{monitors=Config.Json().Deserialize<DesktopMonitor[]>(Encoding.UTF8.GetString(data));}
            catch(ArgumentException){throw new HttpError(503,"The desktop agent returned invalid monitor information.");}
            catch(InvalidOperationException){throw new HttpError(503,"The desktop agent returned invalid monitor information.");}
            if(monitors==null||monitors.Length<1||monitors.Length>64||monitors.Where((m,i)=>m==null||m.index!=i||m.width<1||m.height<1).Any())
                throw new HttpError(503,"The desktop agent returned invalid monitor information.");
            return monitors;
        }
        static void RemoveExpiredShare(){
            if(current==null||!Expired(current))return;
            try{Frame(current,new DesktopInput{width=480,quality=30,monitor=0},true);}catch(HttpError ex){Program.Log(ex);}
            finally{ClearShare();}
        }
        static bool ControlApproved(){var account=DesktopPolicy.ReadAccount();var control=DesktopPolicy.ReadControlAccount();return account!=null&&account.Equals(control);}
        static bool Profile(DesktopInput v){return (v.codec==null||v.codec=="jpeg"||v.codec=="h264"||v.codec=="vp8")&&(v.bandwidthKbps==0||(v.bandwidthKbps>=512&&v.bandwidthKbps<=8000))&&v.width>=480&&v.width<=1920&&v.quality>=30&&v.quality<=85&&v.monitor>=0&&v.monitor<64;}
        static byte[] Frame(Share s,DesktopInput v,bool stop,byte codec=0,bool restart=false){
            lock(s.FrameGate){
            try{using(var pipe=new NamedPipeClientStream(".",DesktopProtocol.Prefix+s.Id,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None)){
                pipe.Connect(900);uint pid,session;if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out pid)||!ProcessIdToSessionId(pid,out session)||session==0)throw new IOException();
                if(s.Managed&&(pid!=s.AgentPid||session!=s.ConsoleId||!VerifyManagedAgent(pid,session)))throw new IOException();
                using(var deadline=new Timer(delegate{try{pipe.Dispose();}catch{}},null,2500,Timeout.Infinite)){
                    var req=new byte[42];Buffer.BlockCopy(DesktopProtocol.Unhex(s.Lease),0,req,0,16);Buffer.BlockCopy(BitConverter.GetBytes(checked(++s.FrameSequence)),0,req,16,8);Buffer.BlockCopy(BitConverter.GetBytes(v.width),0,req,32,4);req[36]=(byte)v.quality;req[37]=(byte)(stop?1:0);Buffer.BlockCopy(BitConverter.GetBytes(v.monitor),0,req,38,4);
                    // Older JPEG agents ignore these authenticated reserved bytes.
                    if(codec!=0){req[24]=codec;req[25]=(byte)(restart?1:0);req[26]=(byte)v.targetFps;req[27]=(byte)(v.gpu?1:0);Buffer.BlockCopy(BitConverter.GetBytes(v.bandwidthKbps),0,req,28,4);}
                    DesktopProtocol.Write(pipe,req);DesktopProtocol.Write(pipe,DesktopProtocol.Mac(s.Secret,"request",req,new byte[0]));pipe.Flush();if(stop)return null;
                    int n=BitConverter.ToInt32(DesktopProtocol.Read(pipe,4),0);if(n<4||n>DesktopProtocol.MaxFrame)throw new IOException();
                    var bytes=DesktopProtocol.Read(pipe,n);var proof=DesktopProtocol.Read(pipe,32);
                    if(!DesktopProtocol.Equal(proof,DesktopProtocol.Mac(s.Secret,"response",req,bytes))||!DesktopProtocol.ValidFrame(bytes,codec))throw new IOException();if(s.Managed&&!VerifyManagedAgent(pid,session))throw new IOException();return bytes;
                }
            }}catch(Exception){throw new HttpError(503,"Approved desktop sharing ended or the console is unavailable.");}
            }
        }
        static object InputPayload(DesktopInput v){
            if(v==null||String.IsNullOrEmpty(v.kind)||String.IsNullOrEmpty(v.inputAction))throw new HttpError(400,"Invalid input operation.");
            object payload=null;
            if(v.kind=="mouse"){
                if(v.inputAction=="move"){
                    if(v.x<0||v.y<0||v.x>65535||v.y>65535)throw new HttpError(400,"Invalid mouse coordinates.");
                    payload=new{kind="mouse",action="move",x=v.x,y=v.y,monitor=v.monitor};
                }else if(v.inputAction=="down"||v.inputAction=="up"){
                    if(v.button!="left"&&v.button!="right"&&v.button!="middle")throw new HttpError(400,"Invalid mouse button.");
                    payload=new{kind="mouse",action=v.inputAction,button=v.button};
                }else if(v.inputAction=="wheel"||v.inputAction=="hwheel"){
                    if(v.wheel<-65536||v.wheel>65536)throw new HttpError(400,"Invalid wheel delta.");
                    payload=new{kind="mouse",action=v.inputAction,wheel=v.wheel};
                }else throw new HttpError(400,"Unknown mouse operation.");
            }else if(v.kind=="key"){
                if(v.inputAction=="text"){
                    if(v.text==null||v.text.Length<1||v.text.Length>1024)throw new HttpError(400,"Invalid Unicode text payload.");
                    payload=new{kind="key",action="text",text=v.text};
                }else if(v.inputAction=="down"||v.inputAction=="up"){
                    if(v.key<1||v.key>255)throw new HttpError(400,"Invalid virtual key.");
                    payload=new{kind="key",action=v.inputAction,key=v.key};
                }else throw new HttpError(400,"Unknown keyboard operation.");
            }else if(v.kind=="state"&&v.inputAction=="release"){
                payload=new{kind="state",action="release"};
            }else if(v.kind=="clipboard"){
                if(v.inputAction!="set"&&v.inputAction!="get"&&v.inputAction!="copy")throw new HttpError(400,"Unknown clipboard operation.");
                if(v.inputAction=="set"&&(v.text==null||v.text.Length>32768))throw new HttpError(400,"Invalid clipboard payload.");
                payload=v.inputAction=="set"?new{kind="clipboard",action="set",text=v.text}:(object)new{kind="clipboard",action=v.inputAction};
            }else throw new HttpError(400,"Unknown input capability.");
            return payload;
        }
        static void ValidateInputBatch(DesktopInput[] events){
            if(events==null||events.Length<1||events.Length>8)throw new HttpError(400,"Invalid input batch.");
            foreach(var item in events){if(item==null||(item.kind!="mouse"&&item.kind!="key"))throw new HttpError(400,"Invalid input batch operation.");InputPayload(item);}
        }
        static string Input(Share s,DesktopInput v){
            if(s==null||!s.Control)throw new HttpError(403,"Full control is not authorized.");
            if(!ControlApproved())throw new HttpError(403,"Full control is not approved for this Windows account.");
            byte[] body=Encoding.UTF8.GetBytes(Config.Json().Serialize(InputPayload(v)));
            try{using(var pipe=new NamedPipeClientStream(".",DesktopProtocol.Prefix+"Input."+s.Id,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None)){
                pipe.Connect(900);uint pid,session;if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out pid)||!ProcessIdToSessionId(pid,out session)||session==0)throw new IOException();
                if(s.Managed&&(pid!=s.AgentPid||session!=s.ConsoleId||!VerifyManagedAgent(pid,session)))throw new IOException();
                using(var deadline=new Timer(delegate{try{pipe.Dispose();}catch{}},null,2500,Timeout.Infinite)){
                    var prefix=new byte[36];Buffer.BlockCopy(DesktopProtocol.Unhex(s.Lease),0,prefix,0,16);Buffer.BlockCopy(BitConverter.GetBytes(checked(++s.InputSequence)),0,prefix,16,8);Buffer.BlockCopy(BitConverter.GetBytes(body.Length),0,prefix,32,4);
                    var mac=DesktopProtocol.Mac(s.Secret,"input",prefix,body);
                    DesktopProtocol.Write(pipe,prefix);DesktopProtocol.Write(pipe,mac);DesktopProtocol.Write(pipe,body);pipe.Flush();
                    if(pipe.ReadByte()!=1)throw new IOException();
                    if(v.kind=="clipboard"&&(v.inputAction=="get"||v.inputAction=="copy")){
                        int n=BitConverter.ToInt32(DesktopProtocol.Read(pipe,4),0);if(n<0||n>DesktopProtocol.MaxClipboardBytes)throw new IOException();
                        return Encoding.UTF8.GetString(DesktopProtocol.Read(pipe,n));
                    }
                    return null;
                }
            }}catch(Exception ex){if(ex is HttpError)throw;throw new HttpError(503,"Remote input is unavailable or the authorized console changed.");}
        }
        static void ReadExact(Stream s,byte[] buffer){
            int offset=0;
            while(offset<buffer.Length){
                int count=s.Read(buffer,offset,buffer.Length-offset);
                if(count<=0)throw new EndOfStreamException();
                offset+=count;
            }
        }
        static byte[] ReadClientFrame(Stream s,out byte opcode){
            byte[] head=new byte[2];ReadExact(s,head);
            bool final=(head[0]&0x80)!=0;opcode=(byte)(head[0]&0x0f);
            bool masked=(head[1]&0x80)!=0;ulong length=(ulong)(head[1]&0x7f);
            if(length==126){byte[] n=new byte[2];ReadExact(s,n);length=(ulong)((n[0]<<8)|n[1]);}
            else if(length==127){byte[] n=new byte[8];ReadExact(s,n);length=0;for(int i=0;i<8;i++)length=(length<<8)|n[i];}
            if(!final||(head[0]&0x70)!=0||!masked||length>16384||(opcode>=8&&length>125))throw new IOException("Invalid WebSocket frame.");
            byte[] mask=new byte[4];ReadExact(s,mask);
            byte[] payload=new byte[(int)length];ReadExact(s,payload);
            for(int i=0;i<payload.Length;i++)payload[i]=(byte)(payload[i]^mask[i&3]);
            return payload;
        }
        sealed class StreamState {
            internal volatile bool Closed;
            readonly object gate=new object();long sent,acknowledged;
            readonly Queue<KeyValuePair<long,int>> pending=new Queue<KeyValuePair<long,int>>();int pendingBytes;
            internal bool Ready {get{lock(gate)return pending.Count<8&&pendingBytes<1024*1024;}}
            internal long Next(int size){lock(gate){if(size<1||size>DesktopProtocol.MaxFrame+12||pending.Count>=8||pendingBytes>=1024*1024)throw new InvalidOperationException("Desktop stream window is full.");long sequence=checked(++sent);pending.Enqueue(new KeyValuePair<long,int>(sequence,size));pendingBytes+=size;return sequence;}}
            internal bool Acknowledge(long sequence){lock(gate){if(sequence<=acknowledged||sequence>sent)return false;acknowledged=sequence;while(pending.Count>0&&pending.Peek().Key<=sequence)pendingBytes-=pending.Dequeue().Value;return true;}}
        }
        sealed class AdaptiveWidth {
            internal int Width; int slow,fast;
            internal int Choose(int requested){if(Width<=0)Width=requested;Width=Math.Min(Width,requested);return Width;}
            internal void Observe(int requested,int interval,long elapsed){
                if(elapsed>interval){slow++;fast=0;if(slow>=8){Width=Math.Max(480,(Width*85)/100);slow=0;}}
                else if(elapsed<interval*3/4){fast++;slow=0;if(fast>=60){Width=Math.Min(requested,Math.Max(Width+1,Width*110/100));fast=0;}}
                else{slow=0;fast=0;}
            }
        }
        static void SendServerFrame(Stream s,byte opcode,byte[] payload){
            if(payload==null)payload=new byte[0];
            if(payload.Length>DesktopProtocol.MaxFrame+12)throw new IOException("WebSocket frame too large.");
            byte[] header;
            if(payload.Length<126){header=new byte[2];header[1]=(byte)payload.Length;}
            else if(payload.Length<=65535){header=new byte[4];header[1]=126;header[2]=(byte)(payload.Length>>8);header[3]=(byte)payload.Length;}
            else{header=new byte[10];header[1]=127;ulong length=(ulong)payload.Length;for(int i=0;i<8;i++)header[9-i]=(byte)((length>>(i*8))&255);}
            header[0]=(byte)(0x80|opcode);s.Write(header,0,header.Length);if(payload.Length>0)s.Write(payload,0,payload.Length);s.Flush();
        }
        internal static void ServeStream(Stream s,Request request,Session session,Func<bool> authorized,bool https,string origin,Action upgraded){
            if(!https||session==null||!session.IsAdmin||!session.MfaEnabled||!authorized())throw new HttpError(403,"Desktop streaming authorization expired.");
            string key=request.Header("Sec-WebSocket-Key"),version=request.Header("Sec-WebSocket-Version"),connection=request.Header("Connection");
            if(String.IsNullOrEmpty(key)||version!="13"||String.IsNullOrEmpty(connection)||!connection.Split(',').Any(x=>String.Equals(x.Trim(),"upgrade",StringComparison.OrdinalIgnoreCase)))throw new HttpError(400,"Invalid WebSocket handshake.");
            if(!String.Equals(request.Header("Origin"),origin,StringComparison.OrdinalIgnoreCase))throw new HttpError(403,"Invalid WebSocket origin.");
            byte[] decoded;
            try{decoded=Convert.FromBase64String(key);}catch{throw new HttpError(400,"Invalid WebSocket key.");}
            if(decoded.Length!=16)throw new HttpError(400,"Invalid WebSocket key.");
            string accept;
            using(var sha=SHA1.Create())accept=Convert.ToBase64String(sha.ComputeHash(Encoding.ASCII.GetBytes(key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            string handshake="HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\nCache-Control: no-store\r\n\r\n";
            byte[] h=Encoding.ASCII.GetBytes(handshake);upgraded();s.Write(h,0,h.Length);s.Flush();

            s.ReadTimeout=3000;s.WriteTimeout=5000;
            byte opcode;
            byte[] payload;
            try{payload=ReadClientFrame(s,out opcode);}catch(EndOfStreamException){throw new HttpError(408,"Desktop stream control frame ended.");}catch(IOException){throw new HttpError(408,"Desktop stream control frame timed out.");}
            if(opcode!=1)throw new HttpError(400,"Desktop stream requires JSON control text.");
            if(payload.Length>16384)throw new HttpError(413,"Desktop stream control frame too large.");
            DesktopInput control;
            try{control=Config.Json().Deserialize<DesktopInput>(Encoding.UTF8.GetString(payload));}catch{throw new HttpError(400,"Invalid desktop stream control JSON.");}
            if(control==null||control.action!="stream")throw new HttpError(400,"Unknown desktop stream control.");
            if(!Profile(control)||control.targetFps<1||control.targetFps>30)throw new HttpError(400,"Invalid desktop stream profile.");
            if(!Slot.Wait(1500))throw new HttpError(429,"Desktop viewer busy.");
            var streamOwner=new object();
            try{var active=vCurrent(session);if(!authorized()||active==null||!DesktopProtocol.IsHex(control.lease,32)||!Access.Equal(active.Lease,control.lease))throw new HttpError(403,"Desktop stream authorization expired.");active.StreamOwner=streamOwner;active.StreamProfile=control;}
            finally{Slot.Release();}
            s.ReadTimeout=Timeout.Infinite;
            var streamState=new StreamState();var writeLock=new object();
            var reader=new Thread(delegate(){
                try{
                    while(!streamState.Closed){
                        byte op;byte[] message=ReadClientFrame(s,out op);
                        if(op==8)break;
                        if(op==9){lock(writeLock)SendServerFrame(s,10,message);continue;}
                        if(op==10)continue;
                        if(op!=1)break;
                        var command=Config.Json().Deserialize<DesktopInput>(Encoding.UTF8.GetString(message));
                        if(command==null)break;
                        if(command.action=="disconnect")break;
                        if(command.action!="ack"||!streamState.Acknowledge(command.sequence))throw new IOException("Invalid desktop frame acknowledgement.");
                    }
                }catch(IOException){}catch(ObjectDisposedException){}catch(ArgumentException){}catch(InvalidOperationException){}catch(Exception ex){Program.Log(ex);}
                finally{streamState.Closed=true;}
            }){IsBackground=true,Name="Desktop stream reader"};
            reader.Start();
            var adaptation=new AdaptiveWidth();var pacing=Stopwatch.StartNew();long nextFrame=0;bool firstFrame=true;
            try{while(!streamState.Closed){
                var cycle=Stopwatch.StartNew();
                if(!authorized())throw new HttpError(403,"Desktop stream authorization expired.");
                byte[] data=null;int frameMonitor=-1;Share captureShare=null;DesktopInput capture=null;
                if(streamState.Ready&&Slot.Wait(0)){
                    try{
                        Share active=vCurrent(session);
                        if(active==null||active.StreamOwner!=streamOwner||Expired(active)||!object.ReferenceEquals(active.Owner,session))throw new HttpError(403,"Desktop stream lease expired.");
                        if(active.StreamProfile!=null && control!=active.StreamProfile){control=active.StreamProfile;firstFrame=true;}
                        if(active.Age.ElapsedMilliseconds-active.LastFrame>=33){
                            active.LastFrame=active.Age.ElapsedMilliseconds;
                            capture=control.adaptive?new DesktopInput{width=adaptation.Choose(control.width),quality=control.quality,monitor=control.monitor,targetFps=control.targetFps,bandwidthKbps=control.bandwidthKbps,gpu=control.gpu}:control;
                            captureShare=active;frameMonitor=control.monitor;
                        }
                    }finally{Slot.Release();}
                }
                if(captureShare!=null){
                    byte codec=(byte)(control.codec=="h264"?1:control.codec=="vp8"?2:0);
                    data=Frame(captureShare,capture,false,codec,firstFrame);
                    firstFrame=false;
                    if(!Slot.Wait(1500))throw new HttpError(429,"Desktop viewer busy.");
                    try{if(!authorized()||captureShare!=vCurrent(session)||captureShare.StreamOwner!=streamOwner||Expired(captureShare))throw new HttpError(403,"Desktop stream authorization expired.");captureShare.Last=captureShare.Age.ElapsedMilliseconds;}
                    finally{Slot.Release();}
                }
                if(data!=null){
                    var message=new byte[data.Length+12];Buffer.BlockCopy(BitConverter.GetBytes(frameMonitor),0,message,0,4);Buffer.BlockCopy(BitConverter.GetBytes(streamState.Next(message.Length)),0,message,4,8);Buffer.BlockCopy(data,0,message,12,data.Length);
                    lock(writeLock)SendServerFrame(s,2,message);
                }
                int interval=(1000+control.targetFps-1)/control.targetFps;
                if(control.adaptive){if(data!=null)adaptation.Observe(control.width,interval,cycle.ElapsedMilliseconds);else if(!streamState.Ready)adaptation.Observe(control.width,interval,interval+1);}
                long period=Stopwatch.Frequency/control.targetFps;
                if(data!=null&&control.bandwidthKbps>0){
                    // A soft frame payload budget. Keep long frames within the viewer watchdog.
                    long waitMs=Math.Min(4000,(data.Length*8L+control.bandwidthKbps-1)/control.bandwidthKbps);
                    period=Math.Max(period,Stopwatch.Frequency*waitMs/1000);
                }
                nextFrame+=period;
                long remaining=nextFrame-pacing.ElapsedTicks;
                if(remaining>0)Thread.Sleep((int)Math.Ceiling(remaining*1000.0/Stopwatch.Frequency));
                else nextFrame=pacing.ElapsedTicks;
            }}finally{streamState.Closed=true;}
        }
        static Share vCurrent(Session session){
            if(current==null||!object.ReferenceEquals(current.Owner,session))return null;
            return current;
        }
        internal static Reply Handle(DesktopInput v,Session session,Func<bool> authorized,bool https,bool development=false,Action<bool> connected=null,int sessionMinutes=60,Action inputStarted=null){
            if(!https&&!development)throw new HttpError(403,"Desktop access requires HTTPS.");
            if(v==null||!Profile(v))throw new HttpError(400,"Invalid desktop request.");
            if(!Slot.Wait(v.action=="disconnect"?3500:1500))throw new HttpError(429,"Desktop viewer busy.");
            try{
                RemoveExpiredShare();
                if(!authorized())throw new HttpError(403,"Desktop authorization expired.");
                if(v.action=="status"){
                    if(v.invitation!=null||v.lease!=null)throw new HttpError(400,"Invalid readiness request.");
                    string console=ConsoleReadiness();
                    if(!authorized())throw new HttpError(403,"Desktop authorization expired.");
                    bool policy=DesktopPolicy.ReadAccount()!=null,verified=false,available=false;
                    if(https&&policy&&console=="user-present")try{uint pid,id;ManagedRendezvous(false,out pid,out id,out available);verified=true;}catch(HttpError){}
                    if(!authorized())throw new HttpError(403,"Desktop authorization expired.");
                    bool control=ControlApproved();
                    var monitors=verified&&available?ManagedMonitors():new DesktopMonitor[0];
                    return Reply.Json(new{console=console,unattended=(https||development)&&verified&&available&&current==null,interactive=control&&verified&&available,agentVerified=verified,managedPolicy=policy,controlPolicy=control,managedHttps=https,development=development,monitors=monitors});
                }
                if(v.action=="connect-managed"){
                    if(!https&&!development)throw new HttpError(403,"Unattended viewing requires HTTPS unless the loopback development bypass is enabled.");
                    if(v.invitation!=null||v.lease!=null)throw new HttpError(400,"Invalid managed connect request.");
                    if(current!=null)throw new HttpError(409,"A desktop viewer is already active. Disconnect it first.");
                    if(sessionMinutes<1||sessionMinutes>1440)throw new HttpError(500,"Invalid desktop session duration.");
                    uint pid,id;bool available;byte[] invitation=ManagedRendezvous(true,out pid,out id,out available,false,sessionMinutes);
                    Share candidate=null;
                    try{
                        var key=new byte[32];Buffer.BlockCopy(invitation,16,key,0,32);var pipeId=new byte[16];Buffer.BlockCopy(invitation,0,pipeId,0,16);
                        candidate=new Share{Owner=session,Id=DesktopProtocol.Hex(pipeId),Secret=key,Lease=DesktopProtocol.Hex(DesktopProtocol.Random(16)),Managed=true,Control=ControlApproved(),AgentPid=pid,ConsoleId=id,MaxAge=sessionMinutes*60000L};
                        if(!authorized())throw new HttpError(403,"Desktop authorization expired.");candidate.LastFrame=candidate.Age.ElapsedMilliseconds;Frame(candidate,v,false);
                        if(!authorized()||!VerifyManagedAgent(pid,id))throw new HttpError(403,"Managed authorization expired.");
                        candidate.Last=candidate.Age.ElapsedMilliseconds;current=candidate;
                        if(connected!=null)connected(current.Control);
                        return Reply.Json(new{lease=current.Lease,computer=Environment.MachineName,windows=Environment.OSVersion.VersionString,managed=true,control=current.Control});
                    }catch{if(candidate!=null){try{Frame(candidate,v,true);}catch{}Array.Clear(candidate.Secret,0,candidate.Secret.Length);}throw;}finally{Array.Clear(invitation,0,invitation.Length);}
                }
                if(v.invitation!=null||!DesktopProtocol.IsHex(v.lease,32)||current==null||!object.ReferenceEquals(current.Owner,session)||!Access.Equal(current.Lease,v.lease))throw new HttpError(403,"Desktop lease unavailable. Reconnect to the approved desktop.");
                if(!current.Replay.Accept(v.sequence))throw new HttpError(409,"Duplicate or stale desktop request refused.");
                if(current.Managed&&(!https||!VerifyManagedAgent(current.AgentPid,current.ConsoleId))){ClearShare();throw new HttpError(403,"Managed desktop authorization expired.");}
                if(v.action=="profile"){if(v.targetFps<1||v.targetFps>30)throw new HttpError(400,"Invalid desktop stream profile.");current.StreamProfile=v;return Reply.Json(new{updated=true});}
                if(v.action=="control"){
                    if(v.control){
                        if(!ControlApproved())throw new HttpError(403,"Full control is not approved for this Windows account.");
                        current.Control=true;
                    }else{
                        if(current.Control)try{Input(current,new DesktopInput{kind="state",inputAction="release"});}
                        catch{
                            try{Frame(current,v,true);}catch(HttpError ex){Program.Log(ex);}
                            ClearShare();throw;
                        }
                        current.Control=false;
                    }
                    return Reply.Json(new{control=current.Control});
                }
                if(v.action=="release-input"){
                    if(!current.Control)throw new HttpError(403,"Full control is not authorized.");
                    Input(current,new DesktopInput{kind="state",inputAction="release"});
                    return Reply.Json(new{released=true});
                }
                if(v.action=="input"){
                    if(!authorized())throw new HttpError(403,"Desktop authorization expired.");
                    if(v.kind=="state")throw new HttpError(400,"Unknown input capability.");
                    string clipboard=Input(current,v);current.Last=current.Age.ElapsedMilliseconds;
                    if(v.kind!="clipboard")current.NoteInput(inputStarted);
                    return clipboard==null?Reply.Json(new{accepted=true}):Reply.Json(new{accepted=true,text=clipboard});
                }
                if(v.action=="input-batch"){
                    ValidateInputBatch(v.events);
                    foreach(var item in v.events){if(!authorized())throw new HttpError(403,"Desktop authorization expired.");Input(current,item);}
                    current.Last=current.Age.ElapsedMilliseconds;current.NoteInput(inputStarted);return Reply.Json(new{accepted=true});
                }
                if(v.action=="disconnect"){var old=current;try{Frame(old,v,true);}catch(HttpError){}finally{ClearShare();}return Reply.Json(new{closed=true});}
                if(v.action!="frame")throw new HttpError(400,"Unknown desktop operation.");
                if(current.Age.ElapsedMilliseconds-current.LastFrame<33)throw new HttpError(429,"Desktop frame rate limit reached.");
                try{current.LastFrame=current.Age.ElapsedMilliseconds;var data=Frame(current,v,false);if(!authorized()||Expired(current))throw new HttpError(403,"Desktop authorization expired.");current.Last=current.Age.ElapsedMilliseconds;return new Reply{Bytes=data,Mime="image/jpeg"};}catch{ClearShare();throw;}
            }finally{Slot.Release();}
        }
    }
}
