param([Parameter(Mandatory=$true)][string]$CoreAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Collections.Generic;

public static class DesktopStreamConcurrencyTest {
    static readonly BindingFlags Instance = BindingFlags.Instance | BindingFlags.NonPublic;
    static readonly BindingFlags Static = BindingFlags.Static | BindingFlags.NonPublic;
    static void Set(object target, string name, object value) { target.GetType().GetField(name, Instance).SetValue(target, value); }
    static byte[] Read(Stream stream, int count) {
        var bytes = new byte[count]; int offset = 0;
        while (offset < count) { int n = stream.Read(bytes, offset, count - offset); if (n <= 0) throw new EndOfStreamException(); offset += n; }
        return bytes;
    }
    static void SendText(Stream stream, string text) {
        var body = Encoding.UTF8.GetBytes(text); var mask = new byte[] { 1, 2, 3, 4 };
        stream.WriteByte(0x81);
        if (body.Length < 126) stream.WriteByte((byte)(0x80 | body.Length));
        else { stream.WriteByte(0x80 | 126); stream.WriteByte((byte)(body.Length >> 8)); stream.WriteByte((byte)body.Length); }
        stream.Write(mask, 0, mask.Length);
        for (int i = 0; i < body.Length; i++) body[i] ^= mask[i % 4];
        stream.Write(body, 0, body.Length); stream.Flush();
    }
    public static void Run(string path) {
        var assembly = Assembly.LoadFrom(path);
        var viewer = assembly.GetType("LinkScope.DesktopViewer", true);
        var session = Activator.CreateInstance(assembly.GetType("LinkScope.Session", true), true);
        Set(session, "Role", "Admin"); Set(session, "MfaEnabled", true);
        var share = Activator.CreateInstance(viewer.GetNestedType("Share", BindingFlags.NonPublic), true);
        string id = Guid.NewGuid().ToString("N"), lease = Guid.NewGuid().ToString("N");
        var secret = new byte[32]; using (var random = RandomNumberGenerator.Create()) random.GetBytes(secret);
        var proofKey = (byte[])secret.Clone();
        Set(share, "Owner", session); Set(share, "Id", id); Set(share, "Lease", lease); Set(share, "Secret", secret); Set(share, "MaxAge", 60000L);
        viewer.GetField("current", Static).SetValue(null, share);
        var slot = (SemaphoreSlim)viewer.GetField("Slot", Static).GetValue(null);
        var request = Activator.CreateInstance(assembly.GetType("LinkScope.Request", true), true);
        var headers = (Dictionary<string,string>)request.GetType().GetField("Headers", Instance).GetValue(request);
        headers["Connection"] = "Upgrade"; headers["Sec-WebSocket-Version"] = "13";
        headers["Sec-WebSocket-Key"] = Convert.ToBase64String(new byte[16]); headers["Origin"] = "https://test";
        var captureStarted = new ManualResetEvent(false); var release = new ManualResetEvent(false);
        Exception pipeError = null, streamError = null;
        var pipeThread = new Thread(delegate() {
            try {
                using (var pipe = new NamedPipeServerStream("LinkScope.Desktop.Attended.v1." + id, PipeDirection.InOut, 1)) {
                    pipe.WaitForConnection(); var frameRequest = Read(pipe, 42); Read(pipe, 32);
                    captureStarted.Set(); if (!release.WaitOne(5000)) throw new TimeoutException("Test capture was not released.");
                    var jpeg = new byte[] { 255, 216, 255, 217 };
                    byte[] proof; using (var mac = new HMACSHA256(proofKey)) {
                        var domain = Encoding.ASCII.GetBytes("response");
                        mac.TransformBlock(domain, 0, domain.Length, domain, 0);
                        mac.TransformBlock(frameRequest, 0, frameRequest.Length, frameRequest, 0);
                        mac.TransformFinalBlock(jpeg, 0, jpeg.Length); proof = mac.Hash;
                    }
                    var length = BitConverter.GetBytes(jpeg.Length);
                    pipe.Write(length, 0, length.Length); pipe.Write(jpeg, 0, jpeg.Length); pipe.Write(proof, 0, proof.Length); pipe.Flush();
                }
            } catch (Exception ex) { pipeError = ex; captureStarted.Set(); }
        }) { IsBackground = true };
        var listener = new TcpListener(IPAddress.Loopback, 0); listener.Start();
        var client = new TcpClient(); client.Connect((IPEndPoint)listener.LocalEndpoint);
        var server = listener.AcceptTcpClient(); listener.Stop(); pipeThread.Start();
        var streamThread = new Thread(delegate() {
            try { viewer.GetMethod("ServeStream", Static).Invoke(null, new object[] { server.GetStream(), request, session, (Func<bool>)(() => true), true, "https://test", (Action)(() => {}) }); }
            catch (TargetInvocationException ex) { streamError = ex.InnerException; }
            catch (Exception ex) { streamError = ex; }
        }) { IsBackground = true };
        try {
            streamThread.Start(); var browser = client.GetStream(); browser.ReadTimeout = 5000;
            int matched = 0; byte[] end = { 13, 10, 13, 10 };
            while (matched < end.Length) { int b = browser.ReadByte(); if (b < 0) throw new EndOfStreamException(); matched = b == end[matched] ? matched + 1 : (b == 13 ? 1 : 0); }
            SendText(browser, "{\"action\":\"stream\",\"lease\":\"" + lease + "\",\"width\":1280,\"quality\":60,\"monitor\":0,\"targetFps\":30}");
            if (!captureStarted.WaitOne(5000) || pipeError != null) throw new Exception("Test capture did not begin.", pipeError);
            if (!slot.Wait(300)) throw new Exception("Capture held the input and lease lock.");
            try { viewer.GetMethod("ClearShare", Static).Invoke(null, null); } finally { slot.Release(); }
            release.Set();
            if (!streamThread.Join(5000) || !pipeThread.Join(5000)) throw new TimeoutException("Streaming test did not stop.");
            if (pipeError != null) throw new Exception("Test pipe failed.", pipeError);
            if (streamError == null || streamError.GetType().Name != "HttpError") throw new Exception("Revoked capture did not fail closed.", streamError);
            if (browser.DataAvailable) throw new Exception("A frame was sent after revocation.");
        } finally {
            release.Set(); client.Close(); server.Close(); listener.Stop();
            streamThread.Join(5000); pipeThread.Join(5000); captureStarted.Dispose(); release.Dispose();
        }
    }
}
'@
[DesktopStreamConcurrencyTest]::Run((Resolve-Path -LiteralPath $CoreAssembly).Path)
Write-Host 'PASS: capture permits concurrent input/lease access and revocation prevents stale frame delivery.'
