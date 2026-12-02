using System;
using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;

namespace LinkScope.Remote {
    internal static class Program {
        internal const string Name = "LinkScopeRemote";
        internal const string Source = "LinkScope Remote Management";
        [STAThread]
        static int Main(string[] args) {
            if (args.Length == 1 && (args[0] == "--managed-desktop" || args[0] == "--start-desktop"))
                return AttendedDesktop.LaunchManaged(args[0] == "--start-desktop");
            if (args.Length == 1 && args[0] == "--check-license") {
                var status = Entitlements.Check();
                Console.WriteLine("Caller-context check only (not service telemetry): " + status.Summary());
                return status.State == "verified" ? 0 : 1;
            }
            if (args.Length != 1 || args[0] != "--service" || Environment.UserInteractive) {
                Console.Error.WriteLine("Use --check-license or start the installed service through SCM."); return 2;
            }
            using (var identity = WindowsIdentity.GetCurrent()) {
                var expected = (SecurityIdentifier)new NTAccount("NT SERVICE", Name).Translate(typeof(SecurityIdentifier));
                if (!expected.Equals(identity.User) || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || Process.GetCurrentProcess().SessionId != 0) return 3;
            }
            ServiceBase.Run(new RemoteService()); return 0;
        }
    }
    internal sealed class RemoteService : ServiceBase {
        readonly object gate = new object();
        Timer timer;
        FileExchange files;
        bool stopping;
        string last;
        DateTime lastUtc;
        internal RemoteService() { ServiceName = Program.Name; CanStop = true; CanShutdown = true; AutoLog = false; }
        protected override void OnStart(string[] args) {
            lock (gate) {
                stopping = false;
                // A missing event source is a provisioning failure, not a healthy state.
                System.Diagnostics.EventLog.WriteEntry(Program.Source, "V91 local foundation starting; optional read-only file exchange; network listener OFF.", EventLogEntryType.Information, 8700);
                files = new FileExchange(); files.Start();
                timer = new Timer(Check, null, TimeSpan.Zero, Timeout.InfiniteTimeSpan);
            }
        }
        void Check(object unused) {
            lock (gate) {
                if (stopping) return;
                try {
                    var status = Entitlements.Check();
                    var summary = status.Summary();
                    var now = DateTime.UtcNow;
                    if (last != summary || now < lastUtc || now - lastUtc >= TimeSpan.FromMinutes(5)) {
                        System.Diagnostics.EventLog.WriteEntry(Program.Source, summary, status.State == "verified" ? EventLogEntryType.Information : EventLogEntryType.Warning, 8701);
                        last = summary; lastUtc = now;
                    }
                } catch (Exception) {
                    // No network endpoint or operation exists to grant on error.
                    // Retry next cycle; do not claim a fresh successful check.
                    last = null;
                } finally { if (!stopping) timer.Change(TimeSpan.FromSeconds(30), Timeout.InfiniteTimeSpan); }
            }
        }
        protected override void OnStop() { StopWorker(); }
        protected override void OnShutdown() { StopWorker(); base.OnShutdown(); }
        void StopWorker() {
            lock (gate) {
                stopping = true;
                if(files!=null){files.Dispose();files=null;}
                if (timer != null) { timer.Dispose(); timer = null; }
                try { System.Diagnostics.EventLog.WriteEntry(Program.Source, "V91 remote service stopped.", EventLogEntryType.Information, 8702); } catch (Exception) { }
            }
        }
    }
}
