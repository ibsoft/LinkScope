param([Parameter(Mandatory=$true)][string]$CoreAssembly)
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $CoreAssembly).Path)
$web = $assembly.GetType('LinkScope.Web', $true)
$render = $web.GetMethod('AddLicenseFooter', [Reflection.BindingFlags]'Static,NonPublic')
$html = '<main></main><footer class="ls-version-footer"><span>Copyright</span><span class="ls-version-value">Version test</span></footer>'
$licensed = $render.Invoke($null, @($html, $true))
$inactive = $render.Invoke($null, @($html, $false))
if ($licensed -notmatch 'id="ls-footer-license"[^>]*>Licensed</span>' -or $licensed -match 'id="ls-footer-license"[^>]* hidden') { throw 'Licensed footer badge was not visible.' }
if ($inactive -notmatch 'id="ls-footer-license"[^>]* hidden>Licensed</span>') { throw 'Unlicensed footer badge was not hidden.' }
$other = '<footer class="ls-version-footer">Other</footer><span class="ls-version-value">Outside</span>'
if ($render.Invoke($null, @($other, $true)) -ne $other) { throw 'Badge was inserted outside the footer.' }
if ($render.Invoke($null, @('<main></main>', $true)) -ne '<main></main>') { throw 'A page without a footer was modified.' }
Write-Host 'PASS: footer badge is visible only for a valid license and inserted within the version footer.'
