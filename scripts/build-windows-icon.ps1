#Requires -Version 5.1
param([Parameter(Mandatory)][string] $ResourceCompiler)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase
$rc = (Get-Item -LiteralPath $ResourceCompiler).FullName
$icons = Join-Path (Split-Path -Parent $PSScriptRoot) 'crates/gui/ui/icons'
[xml]$svg = Get-Content -LiteralPath (Join-Path $icons 'fortress.svg') -Raw
$rect = $svg.svg.rect
$path = $svg.svg.path
$shape = [Windows.Media.Geometry]::Parse($path.d).Clone()
$shape.Transform = [Windows.Media.TranslateTransform]::new(4, 4)
$fill = [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($rect.fill))
$stroke = [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($path.stroke))
$pen = [Windows.Media.Pen]::new($stroke, [double]$path.'stroke-width')
$pen.StartLineCap = $pen.EndLineCap = 'Round'
$pen.LineJoin = 'Round'
$sizes = 16,24,32,48,64,128,256
$frames = foreach ($side in $sizes) {
    $visual = [Windows.Media.DrawingVisual]::new()
    $ctx = $visual.RenderOpen()
    try {
        $ctx.PushTransform([Windows.Media.ScaleTransform]::new($side / 32.0, $side / 32.0))
        $ctx.DrawRoundedRectangle($fill, $null, [Windows.Rect]::new(1, 1, 30, 30), 7, 7)
        $ctx.DrawGeometry($null, $pen, $shape)
    } finally { $ctx.Close() }
    $bitmap = [Windows.Media.Imaging.RenderTargetBitmap]::new($side, $side, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($visual)
    $encoder = [Windows.Media.Imaging.PngBitmapEncoder]::new()
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream = [IO.MemoryStream]::new()
    try { $encoder.Save($stream); ,$stream.ToArray() } finally { $stream.Dispose() }
}
$writer = [IO.BinaryWriter]::new([IO.File]::Create((Join-Path $icons 'fortress.ico')))
try {
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $side = [byte]($sizes[$i] % 256)
        $writer.Write($side); $writer.Write($side); $writer.Write([uint16]0)
        $writer.Write([uint16]1); $writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length); $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
} finally { $writer.Dispose() }
Push-Location $icons
try {
    & $rc /nologo /fo fortress.res fortress.rc
    if ($LASTEXITCODE) { throw "Resource compilation failed ($LASTEXITCODE)." }
} finally { Pop-Location }
