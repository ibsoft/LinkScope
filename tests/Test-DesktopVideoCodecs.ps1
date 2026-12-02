# Generates test frames in memory. An optional output directory supplies browser test fixtures.
param(
    [string]$AgentAssembly = "$PSScriptRoot/../remote/bin/Release/LinkScope.SessionAgent.exe",
    [string]$FrameDirectory
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $AgentAssembly))
$type = $assembly.GetType('LinkScope.Remote.DesktopVideoEncoder', $true)
$encode = $type.GetMethod('Encode', [Reflection.BindingFlags]'Instance,NonPublic')
$protocol = $assembly.GetType('LinkScope.Desktop.DesktopProtocol', $true)
$valid = $protocol.GetMethod('ValidFrame', [Reflection.BindingFlags]'Static,NonPublic')
if ($FrameDirectory) { [void][IO.Directory]::CreateDirectory($FrameDirectory) }
foreach ($codec in [byte[]](1, 2)) {
    foreach ($gpu in @($false, $true)) {
        $encoder = [Activator]::CreateInstance($type, $true)
        $bitmap = New-Object Drawing.Bitmap(482, 272, [Drawing.Imaging.PixelFormat]::Format24bppRgb)
        $written = 0
        try {
            for ($attempt = 0; $attempt -lt 12 -and $written -lt 3; $attempt++) {
                $graphics = [Drawing.Graphics]::FromImage($bitmap)
                try {
                    $graphics.Clear([Drawing.Color]::Navy)
                    $graphics.FillRectangle([Drawing.Brushes]::White, (10 + 64 * $written), 40, 35, 40)
                } finally { $graphics.Dispose() }
                $packet = $encode.Invoke($encoder, @($bitmap.PSObject.BaseObject, $codec, 80, 15, 0, 0, ($attempt -eq 0), $gpu, 2))
                if ($null -eq $packet) { continue }
                if (!$valid.Invoke($null, @($packet, $codec)) -or $valid.Invoke($null, @($packet,[byte]0))) {
                    throw 'Invalid video packet or video accepted for JPEG-only capture.'
                }
                if (($written -eq 0 -and $packet[5] -ne 1) -or ($written -eq 1 -and $packet[5] -ne 0)) {
                    throw 'Expected an initial keyframe followed by a delta frame.'
                }
                if (!$gpu -and $packet[14] -ne $codec) { throw 'Software-only mode selected another backend.' }
                if ($FrameDirectory) {
                    $file = Join-Path $FrameDirectory ("{0}-{1}-{2}.lsv" -f $codec, $gpu, $written)
                    [IO.File]::WriteAllBytes($file, $packet)
                }
                $backend = $packet[14]
                $written++
            }
            if ($written -ne 3) { throw "No working encoder for codec $codec in GPU preference $gpu." }
            $restart = $encode.Invoke($encoder, @($bitmap.PSObject.BaseObject, $codec, 80, 15, 0, 0, $true, $gpu, 2))
            if (!$restart -or $restart[5] -ne 1) { throw 'Restart did not produce an independent keyframe.' }
            Write-Output "PASS codec=$codec automaticGPU=$gpu backend=$backend key/delta and restart"
        } finally { $encoder.Dispose(); $bitmap.Dispose() }
    }
}
