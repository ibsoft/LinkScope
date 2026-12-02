using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using LinkScope.Desktop;

namespace LinkScope.Remote {
    // Lives on one approved share's capture thread. FFmpeg only receives raw pixels via stdin.
    internal sealed class DesktopVideoEncoder : IDisposable {
        readonly HashSet<byte> failed = new HashSet<byte>();
        Process process;
        byte[] pixels;
        string activeProfile;
        internal byte FallbackReason { get; private set; }
        internal const byte MissingFfmpeg = 1, TryingAnotherEncoder = 2,
                            EncoderUnavailable = 3, UnsupportedSize = 4;

        static string EncoderPath() {
            string local = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                                        "LinkScope Desktop Sharing", "ffmpeg.exe");
            return File.Exists(local) ? local : Path.Combine(Environment.SystemDirectory, "ffmpeg.exe");
        }

        // Backend IDs are included in each frame only after that encoder has produced output.
        static readonly byte[] H264Automatic = {3, 4, 5, 6, 1};
        static readonly byte[] Vp8Automatic = {7, 2};
        byte Backend(byte codec, bool gpu) {
            if (!gpu) return failed.Contains(codec) ? (byte)0 : codec;
            foreach (byte backend in codec == 1 ? H264Automatic : Vp8Automatic)
                if (!failed.Contains(backend)) return backend;
            return 0;
        }

        static Process Start(byte codec, byte backend, int width, int height, int quality, int fps, int budget) {
            string path = EncoderPath();
            if (!File.Exists(path)) throw new FileNotFoundException("Desktop video encoder unavailable.");
            int crf = 40 - (quality - 30) * 22 / 55;
            int target = budget > 0 ? budget : Math.Max(512, width * height / 200);
            string settings;
            switch (backend) {
                case 1: settings = "-c:v libx264 -preset ultrafast -tune zerolatency -profile:v baseline -level:v 4.0 -crf {0}"; break;
                case 2: settings = "-c:v libvpx -deadline realtime -cpu-used 8 -lag-in-frames 0 -auto-alt-ref 0 -crf {0} -b:v {1}k"; break;
                case 3: settings = "-c:v h264_nvenc -preset p1 -tune ull -profile:v baseline -level:v 4.0 -zerolatency 1 -delay 0 -rc constqp -qp {0}"; break;
                case 4: settings = "-c:v h264_qsv -preset veryfast -profile:v baseline -level:v 40 -look_ahead 0 -async_depth 1 -global_quality {0}"; break;
                case 5: settings = "-c:v h264_amf -usage ultralowlatency -quality speed -profile:v constrained_baseline -level 4.0 -rc cqp -qp_i {0} -qp_p {0}"; break;
                case 6: settings = "-c:v h264_mf -hw_encoding 1 -scenario display_remoting -profile:v 66 -level:v 40 -b:v {1}k"; break;
                case 7: settings = "-vf format=nv12,hwupload -c:v vp8_vaapi -async_depth 1 -b:v {1}k"; break;
                default: throw new InvalidOperationException("Unknown desktop encoder.");
            }
            settings = String.Format(CultureInfo.InvariantCulture, settings, crf, target);
            if (backend != 7) settings += backend <= 2 ? " -pix_fmt yuv420p" : " -pix_fmt nv12";
            if (codec == 1) settings += " -bf 0 -bsf:v h264_mp4toannexb";
            // The first tee output describes each packet before the second writes its bytes.
            string args = String.Format(CultureInfo.InvariantCulture,
                "-hide_banner -loglevel error -nostdin {0} -protocol_whitelist pipe -f rawvideo -pixel_format bgr24 -video_size {1}x{2} -framerate {3} -i pipe:0 -map 0:v:0 -an {4} -threads 2 -g {5} -f tee [f=framecrc:flush_packets=1]pipe:2|[f={6}:flush_packets=1]pipe:1",
                backend == 7 ? "-init_hw_device vaapi=gpu -filter_hw_device gpu" : "",
                width, height, fps, settings, fps * 2, codec == 1 ? "h264" : "data");
            return Process.Start(new ProcessStartInfo(path, args) {
                UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(path),
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            });
        }

        void WritePixels(Bitmap bitmap) {
            int row = bitmap.Width * 3, length = row * bitmap.Height;
            if (pixels == null || pixels.Length != length) pixels = new byte[length];
            var bits = bitmap.LockBits(new Rectangle(0, 0, bitmap.Width, bitmap.Height),
                                       ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
            try {
                if (bits.Stride == row) Marshal.Copy(bits.Scan0, pixels, 0, length);
                else for (int y = 0; y < bitmap.Height; ++y)
                    Marshal.Copy(IntPtr.Add(bits.Scan0, y * bits.Stride), pixels, y * row, row);
            } finally { bitmap.UnlockBits(bits); }
            Stream input = process.StandardInput.BaseStream;
            input.Write(pixels, 0, length);
            input.Flush();
        }

        static int ReadPacketSize(StreamReader metadata) {
            string line;
            // Each encoder writes a short stream header and one framecrc line per packet.
            while ((line = metadata.ReadLine()) != null) {
                if (line.StartsWith("#", StringComparison.Ordinal)) continue;
                string[] fields = line.Split(',');
                int size;
                if (fields.Length >= 6 && fields[0].Trim() == "0" &&
                    Int32.TryParse(fields[4].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out size) &&
                    size > 0 && size <= DesktopProtocol.MaxFrame - DesktopProtocol.VideoHeader) return size;
                break;
            }
            throw new IOException("Desktop encoder did not produce a bounded video packet.");
        }

        static bool KeyFrame(byte codec, byte[] payload) {
            if (codec == 2) return (payload[0] & 1) == 0;
            for (int i = 0; i + 3 < payload.Length; ++i)
                if (payload[i] == 0 && payload[i + 1] == 0 && payload[i + 2] == 1 &&
                    (payload[i + 3] & 31) == 5) return true;
            return false;
        }

        internal byte[] Encode(Bitmap bitmap, byte codec, int quality, int fps, int budget, int monitor,
                               bool restart, bool gpu, int captureMs) {
            FallbackReason = 0;
            if (codec == 0) { Dispose(); return null; }
            if (process == null && !File.Exists(EncoderPath())) { FallbackReason = MissingFfmpeg; return null; }
            byte backend = Backend(codec, gpu);
            if (backend == 0) { FallbackReason = EncoderUnavailable; Dispose(); return null; }
            if ((bitmap.Width & 1) != 0 || (bitmap.Height & 1) != 0) { FallbackReason = UnsupportedSize; return null; }
            var timing = Stopwatch.StartNew();
            try {
                string profile = String.Join("/", backend, bitmap.Width, bitmap.Height, quality, fps, budget, monitor);
                if (restart || profile != activeProfile) {
                    Dispose();
                    process = Start(codec, backend, bitmap.Width, bitmap.Height, quality, fps, budget);
                    activeProfile = profile;
                }
                Process child = process;
                // A faulty codec must release the pipes before the capture request expires.
                using (var deadline = new Timer(delegate { Stop(child); }, null, 1500, Timeout.Infinite)) {
                    WritePixels(bitmap);
                    int size = ReadPacketSize(child.StandardError);
                    var payload = DesktopProtocol.Read(child.StandardOutput.BaseStream, size);
                    var packet = new byte[DesktopProtocol.VideoHeader + size];
                    packet[0] = 76; packet[1] = 83; packet[2] = 86; packet[3] = 1;
                    packet[4] = codec; packet[5] = (byte)(KeyFrame(codec, payload) ? 1 : 0);
                    Buffer.BlockCopy(BitConverter.GetBytes(captureMs), 0, packet, 6, 4);
                    Buffer.BlockCopy(BitConverter.GetBytes((int)timing.ElapsedMilliseconds), 0, packet, 10, 4);
                    packet[14] = backend;
                    Buffer.BlockCopy(payload, 0, packet, DesktopProtocol.VideoHeader, size);
                    return packet;
                }
            } catch (Exception ex) {
                if (!(ex is IOException || ex is Win32Exception || ex is InvalidOperationException ||
                      ex is UnauthorizedAccessException || ex is ExternalException)) throw;
                failed.Add(backend);
                FallbackReason = Backend(codec, gpu) == 0 ? EncoderUnavailable : TryingAnotherEncoder;
                Dispose();
                return null;
            }
        }

        static void Stop(Process child) {
            try { if (!child.HasExited) child.Kill(); } catch (InvalidOperationException) {} catch (Win32Exception) {}
        }

        public void Dispose() {
            if (process != null) {
                Stop(process);
                process.StandardInput.BaseStream.Dispose();
                process.StandardOutput.Dispose();
                process.StandardError.Dispose();
                process.Dispose();
                process = null;
            }
            activeProfile = null;
            pixels = null;
        }
    }
}
