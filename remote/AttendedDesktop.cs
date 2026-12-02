using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.Web.Script.Serialization;
using LinkScope.Desktop;

namespace LinkScope.Remote {
    // Runs only in the explicitly administrator-approved interactive account. Never from SCM.
    internal sealed class AttendedDesktop : Form {
        readonly TextBox invitation=new TextBox(); readonly Label status=new Label(); readonly Button start=new Button(); readonly Button stop=new Button();
        NotifyIcon tray; ContextMenuStrip trayMenu; ToolStripMenuItem trayStatus; Icon trayIcon;
        readonly object gate=new object(); NamedPipeServerStream active; Thread worker; volatile bool sharing; readonly System.Windows.Forms.Timer clock=new System.Windows.Forms.Timer();
        byte[] secret; string id; Stopwatch duration; int sessionId; long maxDurationMs=300000;
        readonly bool managed; volatile bool closing; Thread rendezvousWorker; NamedPipeServerStream rendezvous;
        Thread inputWorker; NamedPipeServerStream inputPipe;
        readonly HashSet<ushort> heldKeys=new HashSet<ushort>();
        readonly HashSet<string> heldButtons=new HashSet<string>();
        [DllImport("user32.dll",SetLastError=true)] static extern IntPtr OpenInputDesktop(uint flags,bool inherit,uint access);
        [DllImport("user32.dll",SetLastError=true)] static extern bool CloseDesktop(IntPtr h);
        [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)] static extern bool GetUserObjectInformationW(IntPtr h,int index,System.Text.StringBuilder info,int size,out int needed);
        [DllImport("wtsapi32.dll",SetLastError=true,ExactSpelling=true)] static extern bool WTSQuerySessionInformationW(IntPtr server,int session,int info,out IntPtr buffer,out int bytes);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
        [DllImport("user32.dll",SetLastError=true)] static extern uint SendInput(uint count,INPUT[] inputs,int size);
        [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll",SetLastError=true)] static extern IntPtr GetDC(IntPtr window);
        [DllImport("user32.dll",SetLastError=true)] static extern int ReleaseDC(IntPtr window,IntPtr dc);
        [DllImport("gdi32.dll",SetLastError=true)] static extern int SetStretchBltMode(IntPtr dc,int mode);
        [DllImport("gdi32.dll",SetLastError=true)] static extern bool StretchBlt(IntPtr dest,int x,int y,int width,int height,IntPtr source,int sourceX,int sourceY,int sourceWidth,int sourceHeight,int operation);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetKernelObjectSecurity(IntPtr handle,int info,byte[] descriptor,int length,out int needed);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool SetKernelObjectSecurity(IntPtr handle,int info,byte[] descriptor);
        [DllImport("shcore.dll")] static extern int SetProcessDpiAwareness(int awareness);
        [DllImport("shcore.dll")] static extern int GetProcessDpiAwareness(IntPtr process,out int awareness);
        [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint flags; public uint time; public UIntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public UIntPtr dwExtraInfo; }
        [StructLayout(LayoutKind.Sequential)] struct HARDWAREINPUT { public uint uMsg; public ushort wParamL; public ushort wParamH; }
        [StructLayout(LayoutKind.Explicit)] struct MOUSEKEYBDHARDWAREINPUT { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; [FieldOffset(0)] public HARDWAREINPUT hi; }
        [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public MOUSEKEYBDHARDWAREINPUT data; }
        const uint INPUT_MOUSE=0,INPUT_KEYBOARD=1;
        const uint MOUSEEVENTF_MOVE=0x0001,MOUSEEVENTF_LEFTDOWN=0x0002,MOUSEEVENTF_LEFTUP=0x0004,MOUSEEVENTF_RIGHTDOWN=0x0008,MOUSEEVENTF_RIGHTUP=0x0010,MOUSEEVENTF_MIDDLEDOWN=0x0020,MOUSEEVENTF_MIDDLEUP=0x0040,MOUSEEVENTF_ABSOLUTE=0x8000,MOUSEEVENTF_VIRTUALDESK=0x4000,MOUSEEVENTF_WHEEL=0x0800,MOUSEEVENTF_HWHEEL=0x1000;
        const uint KEYEVENTF_KEYUP=0x0002,KEYEVENTF_UNICODE=0x0004;
        static readonly ImageCodecInfo JpegEncoder=ImageCodecInfo.GetImageEncoders().First(x=>x.MimeType=="image/jpeg");
        static bool ActiveDesktop(int session){
            IntPtr b; int n;if(!WTSQuerySessionInformationW(IntPtr.Zero,session,8,out b,out n))return false;
            try{if(n<4||Marshal.ReadInt32(b)!=0)return false;}finally{WTSFreeMemory(b);}
            IntPtr desk=OpenInputDesktop(0,false,1);if(desk==IntPtr.Zero)return false;
            try{var name=new System.Text.StringBuilder(128);int needed;return GetUserObjectInformationW(desk,2,name,name.Capacity*2,out needed)&&name.ToString()=="Default";}finally{CloseDesktop(desk);}
        }
        static int StartupBlocked(bool manual,string message){
            if(manual)MessageBox.Show(message,"LinkScope Desktop Sharing",MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 2;
        }
        internal static int LaunchManaged(bool manual){
            if(!Environment.UserInteractive||Process.GetCurrentProcess().SessionId==0)return 2;
            if(!DesktopPolicy.TrustedAgentFile())
                return StartupBlocked(manual,"The installed Session Agent could not be verified. Use LinkScope Setup > Advanced / manual > Install desktop agent.");
            var approved=DesktopPolicy.ReadAccount();
            if(approved==null)
                return StartupBlocked(manual,"Desktop access has not been approved. Open LinkScope Setup > Advanced / manual and choose Unattended desktop access.");
            using(var identity=WindowsIdentity.GetCurrent())
                if(!approved.Equals(identity.User))return StartupBlocked(manual,"Sign in to Windows with the account approved for LinkScope Desktop Sharing.");

            bool first;using(var mutex=new Mutex(true,"Local\\LinkScope.ManagedDesktop.v1",out first)){
                if(!first){
                    if(manual)MessageBox.Show("The Session Agent is already running. Look for its icon in the Windows notification area.","LinkScope Desktop Sharing",MessageBoxButtons.OK,MessageBoxIcon.Information);
                    return 0;
                }
                try{
                    try{EnablePerMonitorDpi();PermitServiceVerification();}
                    catch(Exception ex){MessageBox.Show("The desktop agent could not start securely. "+ex.Message,"LinkScope desktop",MessageBoxButtons.OK,MessageBoxIcon.Error);return 2;}
                    try{Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);Application.Run(new AttendedDesktop(true));return 0;}
                    catch(Exception ex){MessageBox.Show("The desktop agent could not start. "+ex.Message,"LinkScope desktop",MessageBoxButtons.OK,MessageBoxIcon.Error);return 2;}
                }finally{mutex.ReleaseMutex();}
            }
        }
        static void EnablePerMonitorDpi(){
            int result=SetProcessDpiAwareness(2);
            if(result==0)return;
            int current;
            if(GetProcessDpiAwareness(IntPtr.Zero,out current)!=0||current!=2)Marshal.ThrowExceptionForHR(result);
        }
        static void PermitServiceVerification(){
            var service=(SecurityIdentifier)new NTAccount("NT SERVICE","LinkScope").Translate(typeof(SecurityIdentifier));
            IntPtr process=GetCurrentProcess(),token;
            if(!OpenProcessToken(process,0x00060008,out token))throw new Win32Exception(Marshal.GetLastWin32Error());
            try{
                GrantObjectAccess(process,service,0x1000);
                GrantObjectAccess(token,service,0x0008);
            }finally{CloseHandle(token);}
        }
        static void GrantObjectAccess(IntPtr handle,SecurityIdentifier service,int rights){
            int needed;
            GetKernelObjectSecurity(handle,4,null,0,out needed);
            if(needed<=0||needed>65536)throw new Win32Exception(Marshal.GetLastWin32Error());
            byte[] data=new byte[needed];
            if(!GetKernelObjectSecurity(handle,4,data,data.Length,out needed))throw new Win32Exception(Marshal.GetLastWin32Error());
            var descriptor=new RawSecurityDescriptor(data,0);
            var acl=descriptor.DiscretionaryAcl;
            if(acl==null)throw new InvalidOperationException("The desktop agent security descriptor has no access control list.");
            int index=0;
            while(index<acl.Count&&(acl[index].AceFlags&AceFlags.Inherited)==0&&acl[index].AceType==AceType.AccessDenied)index++;
            acl.InsertAce(index,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,rights,service,false,null));
            data=new byte[descriptor.BinaryLength];descriptor.GetBinaryForm(data,0);
            if(!SetKernelObjectSecurity(handle,4,data))throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        bool ManagedAllowed(){return !managed||(!closing&&DesktopPolicy.EnabledForCurrentUser()&&DesktopPolicy.WTSGetActiveConsoleSessionId()==(uint)sessionId);}
        AttendedDesktop(bool isManaged){
            managed=isManaged;
            sessionId=Process.GetCurrentProcess().SessionId;Text="LinkScope | Attended desktop sharing";Size=new Size(650,270);MinimumSize=Size;StartPosition=FormStartPosition.CenterScreen;TopMost=true;ShowInTaskbar=true;FormBorderStyle=FormBorderStyle.FixedDialog;MaximizeBox=false;
            BackColor=Color.FromArgb(22,35,47);ForeColor=Color.White;Font=new Font("Segoe UI",10);
            var title=new Label{Text="Share your primary display (view only)",AutoSize=true,Location=new Point(20,18),Font=new Font("Segoe UI",15,FontStyle.Bold)};
            var desc=new Label{Text="Only share with an administrator you trust. Your screen may contain private data.\r\nThe invitation lasts at most five minutes. Stop sharing at any time.",AutoSize=true,Location=new Point(20,54)};
            invitation.SetBounds(20,110,590,28);invitation.ReadOnly=true;invitation.UseSystemPasswordChar=true;
            var reveal=new CheckBox{Text="Show invitation",AutoSize=true,Location=new Point(20,142)};reveal.CheckedChanged+=delegate{invitation.UseSystemPasswordChar=!reveal.Checked;};
            start.Text="Start sharing";start.SetBounds(20,175,155,32);start.Click+=delegate{BeginShare();};stop.Text="Stop sharing";stop.SetBounds(185,175,155,32);stop.Enabled=false;stop.Click+=delegate{EndShare("Stopped");};
            status.SetBounds(350,175,260,32);status.Text="Not sharing";Controls.AddRange(new Control[]{title,desc,invitation,reveal,start,stop,status});
            clock.Interval=500;clock.Tick+=delegate{if(managed&&!DesktopPolicy.EnabledForCurrentUser()){Close();return;}if(sharing&&(!ManagedAllowed()||!ActiveDesktop(sessionId)||duration.ElapsedMilliseconds>=maxDurationMs))EndShare("Sharing ended");else if(sharing)status.Text="SHARING · "+Math.Max(0,(maxDurationMs-duration.ElapsedMilliseconds)/1000)+"s remaining";};clock.Start();
            if(managed){TopMost=false;ShowInTaskbar=false;Text="LinkScope | Administrator-approved desktop viewing";title.Text="Unattended viewing is enabled for this account";desc.Text="Only licensed HTTPS administrators with MFA may connect.\r\nClose this window to stop access until the next sign-in.";invitation.Visible=false;reveal.Visible=false;start.Visible=false;stop.Text="Stop and close";stop.Enabled=true;status.Text="Waiting for authorized viewer";stop.Click+=delegate{Close();};CreateTray();Shown+=delegate{rendezvousWorker=new Thread(ManagedRendezvous){IsBackground=true,Name="Managed desktop rendezvous"};rendezvousWorker.Start();Hide();};}
            FormClosing+=delegate{closing=true;lock(gate){if(rendezvous!=null)try{rendezvous.Dispose();}catch{}}EndShare("Stopped");};Resize+=delegate{if(WindowState==FormWindowState.Minimized){if(managed)Hide();else if(sharing)EndShare("Stopped on minimize");}};
        }
        protected override void Dispose(bool disposing){
            if(disposing){clock.Stop();clock.Dispose();if(tray!=null){tray.Visible=false;tray.Dispose();tray=null;}if(trayMenu!=null){trayMenu.Dispose();trayMenu=null;}if(trayIcon!=null){trayIcon.Dispose();trayIcon=null;}}
            base.Dispose(disposing);
        }
        void CreateTray(){
            trayIcon=Icon.ExtractAssociatedIcon(typeof(AttendedDesktop).Assembly.Location);
            if(trayIcon==null)throw new InvalidOperationException("The desktop agent notification icon is unavailable.");
            trayMenu=new ContextMenuStrip();trayStatus=new ToolStripMenuItem{Enabled=false};trayMenu.Items.Add(trayStatus);
            trayMenu.Items.Add("Open desktop viewing",null,delegate{ShowFromTray();});
            trayMenu.Items.Add("Stop and close",null,delegate{Close();});
            tray=new NotifyIcon{Icon=trayIcon,ContextMenuStrip=trayMenu,Visible=true};
            tray.DoubleClick+=delegate{ShowFromTray();};UpdateTray();
        }
        void ShowFromTray(){Show();WindowState=FormWindowState.Normal;Activate();}
        void UpdateTray(){if(tray==null)return;string text=sharing?"LinkScope desktop: sharing active":"LinkScope desktop: waiting for viewer";if(tray.Text!=text)tray.Text=text;trayStatus.Text=sharing?"Sharing active":"Waiting for authorized viewer";}
        void BeginShare(int minutes=5){
            if(sharing||worker!=null||!ManagedAllowed()||!ActiveDesktop(sessionId))return;
            if(minutes<1||minutes>1440)throw new ArgumentOutOfRangeException("minutes");
            try{var sid=(SecurityIdentifier)new NTAccount("NT SERVICE","LinkScope").Translate(typeof(SecurityIdentifier));id=DesktopProtocol.Hex(DesktopProtocol.Random(16));secret=DesktopProtocol.Random(32);maxDurationMs=minutes*60000L;duration=Stopwatch.StartNew();sharing=true;if(!managed)invitation.Text=id+"."+DesktopProtocol.Hex(secret);start.Enabled=false;stop.Enabled=true;status.Text="SHARING · waiting for viewer";worker=new Thread(delegate(){Serve(sid);}){IsBackground=true,Name="Attended desktop"};worker.Start();inputWorker=new Thread(delegate(){ServeInput(sid);}){IsBackground=true,Name="Managed desktop input"};inputWorker.Start();UpdateTray();if(tray!=null)tray.ShowBalloonTip(3000,"LinkScope desktop","An approved remote desktop session is starting.",ToolTipIcon.Info);}
            catch{EndShare("Cannot start sharing");}
        }
        void EndShare(string message){sharing=false;lock(gate){if(active!=null)try{active.Dispose();}catch{}if(inputPipe!=null)try{inputPipe.Dispose();}catch{} }invitation.Clear();start.Enabled=worker==null||!worker.IsAlive;stop.Enabled=managed;status.Text=managed&&!closing?"Waiting for authorized viewer":message;UpdateTray();}
        void Serve(SecurityIdentifier coreSid){
            var encoder = new DesktopVideoEncoder();
            ulong lastSequence=0;byte[] owner=null;var limiter=Stopwatch.StartNew();long last=-1000;long lastViewer=0;
            try{while(sharing&&duration.ElapsedMilliseconds<maxDurationMs){
                if(owner!=null&&duration.ElapsedMilliseconds-lastViewer>15000)break;
                if(managed&&owner==null&&duration.ElapsedMilliseconds>10000)break;
                var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
                using(var me=WindowsIdentity.GetCurrent())acl.AddAccessRule(new PipeAccessRule(me.User,PipeAccessRights.FullControl,AccessControlType.Allow));
                acl.AddAccessRule(new PipeAccessRule(coreSid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
                using(var p=new NamedPipeServerStream(DesktopProtocol.Prefix+id,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,65536,acl)){
                    lock(gate){if(!sharing)break;active=p;}
                    using(var timeout=new System.Threading.Timer(delegate{try{p.Dispose();}catch{}},null,owner==null?5000:3000,Timeout.Infinite)){
                        try{p.WaitForConnection();                        var req=DesktopProtocol.Read(p,42);var mac=DesktopProtocol.Read(p,32);bool trusted=false;p.RunAsClient(delegate{using(var who=WindowsIdentity.GetCurrent(true)){trusted=who!=null&&new WindowsPrincipal(who).IsInRole(coreSid);}});
                            if(!trusted||!sharing||!ManagedAllowed()||!ActiveDesktop(sessionId)||!DesktopProtocol.Equal(mac,DesktopProtocol.Mac(secret,"request",req,new byte[0])))continue;
                            var viewer=req.Take(16).ToArray();ulong sequence=BitConverter.ToUInt64(req,16);if(sequence==0||sequence<=lastSequence||owner!=null&&!DesktopProtocol.Equal(owner,viewer))continue;lastSequence=sequence;
                            int width=BitConverter.ToInt32(req,32),quality=req[36];bool end=req[37]==1;int monitor=BitConverter.ToInt32(req,38);if(req[37]>1||width<480||width>1920||quality<30||quality>85||monitor<0)continue;
                            if(owner==null)owner=viewer;lastViewer=duration.ElapsedMilliseconds;if(end){sharing=false;break;}
                            if(monitor>=Screen.AllScreens.Length)continue;
                            long wait=33-(limiter.ElapsedMilliseconds-last);if(wait>0)Thread.Sleep((int)wait);last=limiter.ElapsedMilliseconds;
                            if(!sharing||!ManagedAllowed()||!ActiveDesktop(sessionId))break;
                            byte codec=req[24]; int fps=req[26], budget=BitConverter.ToInt32(req,28);
                            if(codec>2 || (codec!=0 && (fps<1 || fps>30 || budget<0 || budget>8000)))continue;
                            var frame=Capture(width,quality,monitor,encoder,codec,fps,budget,req[25]==1,req[27]==1);if(!sharing||!ManagedAllowed()||!ActiveDesktop(sessionId)||duration.ElapsedMilliseconds>=maxDurationMs)break;
                            DesktopProtocol.Write(p,BitConverter.GetBytes(frame.Length));DesktopProtocol.Write(p,frame);DesktopProtocol.Write(p,DesktopProtocol.Mac(secret,"response",req,frame));p.Flush();
                        }catch(IOException){}catch(ObjectDisposedException){}catch(InvalidOperationException){}
                    }
                }
                lock(gate)active=null;
            }}catch{}finally{encoder.Dispose();sharing=false;lock(gate)active=null;if(secret!=null)Array.Clear(secret,0,secret.Length);try{BeginInvoke((Action)delegate{worker=null;EndShare("Sharing ended");});}catch{} }
        }
        // A separate local-only rendezvous hands the existing short-lived invitation to the
        // authenticated core service, never to the browser. The UI remains visible and revocable.
        void ManagedRendezvous(){
            try{
                var coreSid=(SecurityIdentifier)new NTAccount("NT SERVICE","LinkScope").Translate(typeof(SecurityIdentifier));
                var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
                using(var me=WindowsIdentity.GetCurrent())acl.AddAccessRule(new PipeAccessRule(me.User,PipeAccessRights.FullControl,AccessControlType.Allow));
                acl.AddAccessRule(new PipeAccessRule(coreSid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
                string name=DesktopPolicy.Rendezvous+sessionId.ToString(System.Globalization.CultureInfo.InvariantCulture);
                while(!closing&&DesktopPolicy.EnabledForCurrentUser()){
                    using(var pipe=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,acl)){
                        lock(gate){if(closing)break;rendezvous=pipe;}
                        using(var timeout=new System.Threading.Timer(delegate{try{pipe.Dispose();}catch{}},null,3000,Timeout.Infinite)){
                            try{
                                pipe.WaitForConnection();int op=pipe.ReadByte();bool trusted=false;
                                pipe.RunAsClient(delegate{using(var who=WindowsIdentity.GetCurrent(true)){trusted=who!=null&&new WindowsPrincipal(who).IsInRole(coreSid);}});
                                if(!trusted||!ManagedAllowed()||!ActiveDesktop(sessionId)||(op!=0&&op!=1&&op!=2))continue;
                                if(op==0){pipe.WriteByte((byte)(sharing?2:1));pipe.Flush();continue;}
                                if(op==2){
                                    var screens=Screen.AllScreens;
                                    if(screens.Length<1||screens.Length>64)throw new IOException("Unsupported monitor count.");
                                    var monitors=screens.Select((screen,index)=>new{index=index,primary=screen.Primary,width=screen.Bounds.Width,height=screen.Bounds.Height}).ToArray();
                                    byte[] list=Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(monitors));
                                    pipe.WriteByte(1);DesktopProtocol.Write(pipe,BitConverter.GetBytes(list.Length));DesktopProtocol.Write(pipe,list);pipe.Flush();continue;
                                }
                                int minutes=BitConverter.ToInt32(DesktopProtocol.Read(pipe,4),0);
                                if(minutes<1||minutes>1440)throw new IOException("Invalid desktop session duration.");
                                byte[] response=null;
                                try{
                                    Invoke((Action)delegate{
                                        if(closing||sharing||!ManagedAllowed()||!ActiveDesktop(sessionId))return;
                                        BeginShare(minutes);if(!sharing)return;
                                        response=new byte[48];Buffer.BlockCopy(DesktopProtocol.Unhex(id),0,response,0,16);Buffer.BlockCopy(secret,0,response,16,32);
                                    });
                                    if(response==null){pipe.WriteByte(0);pipe.Flush();continue;}
                                    pipe.WriteByte(1);DesktopProtocol.Write(pipe,response);pipe.Flush();
                                }finally{if(response!=null)Array.Clear(response,0,response.Length);}
                            }catch(IOException){}catch(ObjectDisposedException){}catch(InvalidOperationException){}
                        }
                    }
                    lock(gate)rendezvous=null;
                }
            }catch{}finally{lock(gate)rendezvous=null;try{if(!closing)BeginInvoke((Action)delegate{Close();});}catch{}}
        }
        void ServeInput(SecurityIdentifier coreSid){
            ulong lastSequence=0;
            try{
                var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
                acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));
                using(var me=WindowsIdentity.GetCurrent())acl.AddAccessRule(new PipeAccessRule(me.User,PipeAccessRights.FullControl,AccessControlType.Allow));
                acl.AddAccessRule(new PipeAccessRule(coreSid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
                string name=DesktopProtocol.Prefix+"Input."+id;
                while(sharing&&!closing&&ManagedAllowed()&&ActiveDesktop(sessionId)){
                    using(var pipe=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,acl)){
                        lock(gate){if(!sharing||closing)break;inputPipe=pipe;}
                        using(var timeout=new System.Threading.Timer(delegate{try{pipe.Dispose();}catch{}},null,2500,Timeout.Infinite)){
                            try{
                                pipe.WaitForConnection();bool trusted=false;
                                pipe.RunAsClient(delegate{using(var who=WindowsIdentity.GetCurrent(true)){trusted=who!=null&&new WindowsPrincipal(who).IsInRole(coreSid);}});
                                var prefix=DesktopProtocol.Read(pipe,36);
                                int bodyLength=BitConverter.ToInt32(prefix,32);
                                var mac=DesktopProtocol.Read(pipe,32);
                                if(!trusted||bodyLength<2||bodyLength>DesktopProtocol.MaxInput||!sharing||!ManagedAllowed()||!ActiveDesktop(sessionId)||!DesktopPolicy.ControlEnabledForCurrentUser())continue;
                                var body=DesktopProtocol.Read(pipe,bodyLength);
                                if(!DesktopProtocol.Equal(mac,DesktopProtocol.Mac(secret,"input",prefix,body)))continue;
                                ulong sequence=BitConverter.ToUInt64(prefix,16);if(sequence==0||sequence<=lastSequence)continue;lastSequence=sequence;
                                string clipboard=ApplyInput(Encoding.UTF8.GetString(body));
                                pipe.WriteByte(1);
                                if(clipboard!=null){if(clipboard.Length>32768)throw new IOException("Remote clipboard text exceeds 32 KiB.");byte[] text=Encoding.UTF8.GetBytes(clipboard);if(text.Length>DesktopProtocol.MaxClipboardBytes)throw new IOException("Remote clipboard payload exceeds the limit.");DesktopProtocol.Write(pipe,BitConverter.GetBytes(text.Length));DesktopProtocol.Write(pipe,text);}
                                pipe.Flush();
                            }catch(ExternalException){try{pipe.WriteByte(0);pipe.Flush();}catch(IOException){}catch(ObjectDisposedException){}}
                            catch(IOException){}catch(ObjectDisposedException){}catch(InvalidOperationException){}
                        }
                    }
                    lock(gate)inputPipe=null;
                }
            }catch{}finally{lock(gate)inputPipe=null;try{ReleaseInputState();}catch(Win32Exception ex){try{EventLog.WriteEntry(Program.Source,"Could not release remote input: "+ex.Message,EventLogEntryType.Warning,9102);}catch(Exception){}}}
        }
        static INPUT MouseInput(uint flags,int dx=0,int dy=0,uint data=0){
            var mi=new MOUSEINPUT{dx=dx,dy=dy,mouseData=data,flags=flags,time=0,dwExtraInfo=UIntPtr.Zero};
            var union=new MOUSEKEYBDHARDWAREINPUT();union.mi=mi;return new INPUT{type=INPUT_MOUSE,data=union};
        }
        static INPUT KeyInput(ushort key,uint flags,ushort scan=0){
            var ki=new KEYBDINPUT{wVk=key,wScan=scan,dwFlags=flags,time=0,dwExtraInfo=UIntPtr.Zero};
            var union=new MOUSEKEYBDHARDWAREINPUT();union.ki=ki;return new INPUT{type=INPUT_KEYBOARD,data=union};
        }
        static void DispatchInput(INPUT[] inputs){
            if(SendInput((uint)inputs.Length,inputs,Marshal.SizeOf(typeof(INPUT)))!=(uint)inputs.Length)throw new Win32Exception(Marshal.GetLastWin32Error(),"Windows rejected remote input.");
        }
        string ApplyInput(string json){
            if(String.IsNullOrEmpty(json)||json.Length>DesktopProtocol.MaxInput)return null;
            var data=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(json);
            object kindValue,actionValue;if(!data.TryGetValue("kind",out kindValue)||!data.TryGetValue("action",out actionValue))return null;
            string kind=Convert.ToString(kindValue),action=Convert.ToString(actionValue);
            if(kind=="mouse"){
                if(action=="move"){
                    int vx=Convert.ToInt32(data["x"]),vy=Convert.ToInt32(data["y"]);
                    int sx=GetSystemMetrics(78),sy=GetSystemMetrics(79),virtualLeft=GetSystemMetrics(76),virtualTop=GetSystemMetrics(77);
                    if(sx<1||sy<1)throw new IOException("The virtual desktop is unavailable.");
                    int monitor=data.ContainsKey("monitor")?Convert.ToInt32(data["monitor"]):0;
                    var screens=Screen.AllScreens;if(monitor<0||monitor>=screens.Length)throw new IOException("The selected monitor is unavailable.");
                    var bounds=screens[monitor].Bounds;
                    if(vx<0||vy<0||vx>65535||vy>65535)throw new IOException("Invalid mouse coordinates.");
                    long px=bounds.Left+(long)vx*Math.Max(0,bounds.Width-1)/65535,py=bounds.Top+(long)vy*Math.Max(0,bounds.Height-1)/65535;
                    int nx=(int)((px-virtualLeft)*65535/Math.Max(1,sx-1)),ny=(int)((py-virtualTop)*65535/Math.Max(1,sy-1));
                    DispatchInput(new[]{MouseInput(MOUSEEVENTF_MOVE|MOUSEEVENTF_ABSOLUTE|MOUSEEVENTF_VIRTUALDESK,nx,ny)});
                }else{
                    if(action=="wheel"){
                        int wheel=Convert.ToInt32(data["wheel"]);
                        DispatchInput(new[]{MouseInput(MOUSEEVENTF_WHEEL,0,0,unchecked((uint)wheel))});return null;
                    }else if(action=="hwheel"){
                        int wheel=Convert.ToInt32(data["wheel"]);
                        DispatchInput(new[]{MouseInput(MOUSEEVENTF_HWHEEL,0,0,unchecked((uint)wheel))});return null;
                    }
                    string button=Convert.ToString(data["button"]);uint flags;
                    if(action=="down")flags=button=="right"?MOUSEEVENTF_RIGHTDOWN:button=="middle"?MOUSEEVENTF_MIDDLEDOWN:MOUSEEVENTF_LEFTDOWN;
                    else if(action=="up")flags=button=="right"?MOUSEEVENTF_RIGHTUP:button=="middle"?MOUSEEVENTF_MIDDLEUP:MOUSEEVENTF_LEFTUP;
                    else return null;
                    DispatchInput(new[]{MouseInput(flags)});
                    if(action=="down")heldButtons.Add(button);else heldButtons.Remove(button);
                }
            }else if(kind=="key"){
                if(action=="text"){
                    string text=Convert.ToString(data["text"]);
                    if(text==null||text.Length>1024)return null;
                    var inputs=new List<INPUT>();
                    foreach(char c in text){inputs.Add(KeyInput(0,KEYEVENTF_UNICODE,c));inputs.Add(KeyInput(0,KEYEVENTF_UNICODE|KEYEVENTF_KEYUP,c));}
                    if(inputs.Count>0)DispatchInput(inputs.ToArray());
                }else{
                    int vk=Convert.ToInt32(data["key"]);
                    if(vk<1||vk>255)return null;
                    DispatchInput(new[]{KeyInput((ushort)vk,action=="up"?KEYEVENTF_KEYUP:0)});
                    if(action=="down")heldKeys.Add((ushort)vk);else heldKeys.Remove((ushort)vk);
                }
            }else if(kind=="state"&&action=="release"){
                ReleaseInputState();
            }else if(kind=="clipboard"){
                if(action=="set"){
                    string text=Convert.ToString(data["text"]);
                    if(text==null||text.Length>32768)return null;
                    try{Invoke((Action)delegate{if(text.Length==0)Clipboard.Clear();else Clipboard.SetText(text);});}
                    catch(TargetInvocationException ex){throw new IOException("Could not write remote clipboard.",ex.InnerException??ex);}
                }else if(action=="get"||action=="copy"){
                    if(action=="copy"){
                        if(!heldKeys.Contains(17))throw new IOException("Remote copy requires the Control key.");
                        uint before=GetClipboardSequenceNumber();
                        DispatchInput(new[]{KeyInput(67,0),KeyInput(67,KEYEVENTF_KEYUP)});
                        if(before==0)throw new IOException("Remote clipboard sequence is unavailable.");
                        var wait=Stopwatch.StartNew();
                        while(GetClipboardSequenceNumber()==before&&wait.ElapsedMilliseconds<1000&&sharing&&!closing)Thread.Sleep(25);
                        if(!sharing||closing||!ManagedAllowed()||!ActiveDesktop(sessionId)||!DesktopPolicy.ControlEnabledForCurrentUser()||GetClipboardSequenceNumber()==before)throw new IOException("Remote copy did not update the clipboard.");
                    }
                    string text=null;
                    try{Invoke((Action)delegate{if(Clipboard.ContainsText())text=Clipboard.GetText();});}
                    catch(TargetInvocationException ex){throw new IOException("Could not read remote clipboard.",ex.InnerException??ex);}
                    if(action=="copy"&&text==null)throw new IOException("Remote clipboard does not contain plain text.");
                    return text==null?String.Empty:text;
                }
            }
            return null;
        }
        void ReleaseInputState(){
            var inputs=new List<INPUT>();
            foreach(string button in heldButtons)inputs.Add(MouseInput(button=="right"?MOUSEEVENTF_RIGHTUP:button=="middle"?MOUSEEVENTF_MIDDLEUP:MOUSEEVENTF_LEFTUP));
            foreach(ushort key in heldKeys)inputs.Add(KeyInput(key,KEYEVENTF_KEYUP));
            if(inputs.Count>0)DispatchInput(inputs.ToArray());
            heldButtons.Clear();heldKeys.Clear();
        }
        static new byte[] Capture(int width,int quality,int monitor,DesktopVideoEncoder encoder,byte codec,int fps,int budget,bool restart,bool gpu){
            var timing=Stopwatch.StartNew();
            var screens=Screen.AllScreens;if(monitor<0||monitor>=screens.Length)throw new IOException("Invalid monitor.");
            var bounds=screens[monitor].Bounds;if(bounds.Width<1||bounds.Height<1||(long)bounds.Width*bounds.Height>16000000)throw new IOException();
            int w=Math.Min(width,bounds.Width),h=Math.Max(1,(int)((long)bounds.Height*w/bounds.Width));if(h>1080){w=Math.Max(1,w*1080/h);h=1080;}
            if(codec!=0 && w>=2 && h>=2){w-=w%2;h-=h%2;}
            using(var scaled=new Bitmap(w,h,PixelFormat.Format24bppRgb))using(var outg=Graphics.FromImage(scaled))using(var stream=new MemoryStream())using(var parms=new EncoderParameters(1)){
                IntPtr screen=GetDC(IntPtr.Zero);if(screen==IntPtr.Zero)throw new Win32Exception(Marshal.GetLastWin32Error());
                try{
                    IntPtr target=outg.GetHdc();
                    try{if(SetStretchBltMode(target,3)==0||!StretchBlt(target,0,0,w,h,screen,bounds.Left,bounds.Top,bounds.Width,bounds.Height,0x00CC0020))throw new Win32Exception(Marshal.GetLastWin32Error(),"Desktop capture failed.");}
                    finally{outg.ReleaseHdc(target);}
                }finally{if(ReleaseDC(IntPtr.Zero,screen)==0)throw new Win32Exception(Marshal.GetLastWin32Error(),"Could not release the desktop device context.");}
                long capture=timing.ElapsedMilliseconds;timing.Restart();
                var video=encoder.Encode(scaled,codec,quality,fps,budget,monitor,restart,gpu,(int)capture);
                if(video!=null)return video;
                timing.Restart();
                parms.Param[0]=new EncoderParameter(System.Drawing.Imaging.Encoder.Quality,(long)quality);scaled.Save(stream,JpegEncoder,parms);
                long encode=timing.ElapsedMilliseconds;
                if(stream.Length>DesktopProtocol.MaxFrame)throw new IOException();
                return TimedJpeg(stream,(int)capture,(int)encode,encoder.FallbackReason);
            }
        }
        // JPEG APP15 metadata is optional. Older viewers skip the segment.
        static byte[] TimedJpeg(MemoryStream stream,int capture,int encode,byte fallback){
            int extra=fallback==0?16:17;
            if(stream.Length+extra>DesktopProtocol.MaxFrame)return stream.ToArray();
            var raw=stream.GetBuffer();var frame=new byte[(int)stream.Length+extra];
            frame[0]=0xff;frame[1]=0xd8;frame[2]=0xff;frame[3]=0xef;frame[5]=(byte)(extra-2);
            frame[6]=(byte)'L';frame[7]=(byte)'S';frame[8]=(byte)'T';frame[9]=(byte)(fallback==0?1:2);
            Buffer.BlockCopy(BitConverter.GetBytes(capture),0,frame,10,4);
            Buffer.BlockCopy(BitConverter.GetBytes(encode),0,frame,14,4);
            if(fallback!=0)frame[18]=fallback;
            Buffer.BlockCopy(raw,2,frame,extra+2,(int)stream.Length-2);return frame;
        }
    }
}
