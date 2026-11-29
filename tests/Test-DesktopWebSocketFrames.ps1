param([Parameter(Mandatory=$true)][string]$CoreAssembly)
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom($CoreAssembly)
$viewer = $assembly.GetType('LinkScope.DesktopViewer', $true)
$send = $viewer.GetMethod('SendServerFrame', [Reflection.BindingFlags]'Static,NonPublic')
foreach ($size in @(125, 126, 65535, 65536)) {
    $stream = New-Object IO.MemoryStream
    $payload = New-Object byte[] $size
    $payload[0] = 123
    $payload[$size - 1] = 231
    $arguments = New-Object 'object[]' 3
    $arguments[0] = $stream.PSObject.BaseObject
    $arguments[1] = [byte]2
    $arguments[2] = $payload.PSObject.BaseObject
    [void]$send.Invoke($null, $arguments)
    $bytes = $stream.ToArray()
    if ($bytes[0] -ne 130) { throw "Invalid frame opcode at $size." }
    if ($size -lt 126) { $header = 2; $length = $bytes[1] }
    elseif ($size -le 65535) {
        $header = 4
        if ($bytes[1] -ne 126) { throw "Invalid 16-bit frame header at $size." }
        $length = ([long]$bytes[2] -shl 8) -bor $bytes[3]
    } else {
        $header = 10
        if ($bytes[1] -ne 127) { throw "Invalid 64-bit frame header at $size." }
        $length = 0L
        for ($i = 2; $i -lt 10; $i++) { $length = ($length -shl 8) -bor $bytes[$i] }
    }
    if ($length -ne $size -or $bytes.Length -ne $size + $header -or
        $bytes[$header] -ne 123 -or $bytes[$bytes.Length - 1] -ne 231) {
        throw "Invalid frame length or payload at $size."
    }
}
Write-Host 'PASS: WebSocket frame length boundaries and payload.'
