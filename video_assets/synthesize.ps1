param(
    [Parameter(Mandatory=$true)][string]$InputJson,
    [Parameter(Mandatory=$true)][string]$OutDir
)

Add-Type -AssemblyName System.Speech

$items = Get-Content -Raw -Encoding UTF8 -LiteralPath $InputJson | ConvertFrom-Json
$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$synth.SelectVoice('Microsoft Huihui Desktop')
$synth.Rate = 1
$synth.Volume = 100

foreach ($item in $items) {
    $output = Join-Path $OutDir ($item.id + '.wav')
    $synth.SetOutputToWaveFile($output)
    $synth.Speak([string]$item.say)
    $synth.SetOutputToNull()
}

$synth.Dispose()
Write-Output ("SYNTHESIZED " + $items.Count)
