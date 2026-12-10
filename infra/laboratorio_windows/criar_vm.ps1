# Laboratorio do Den: uma maquina Windows Server de verdade, no Hyper-V, para a troca de senha e a descoberta de
# contas locais do Windows. Rode uma vez, no PowerShell como administrador:
#
#   powershell -ExecutionPolicy Bypass -File C:\Projetos\Panthera_Den\infra\laboratorio_windows\criar_vm.ps1
#
# Usa o VHDX de avaliacao da Microsoft (180 dias) baixado em D:\PantheraDen\windows: o proprio arquivo vira o disco
# da VM, sem copia. Nada de clique no Windows: a resposta da instalacao (unattend) define a senha do Administrator, e o
# SetupComplete cria as contas, liga o WinRM por HTTPS (certificado proprio) e o RDP, e ativa a avaliacao.
#
# Rede: uma placa na Default Switch (internet, para ativar) e outra num switch interno "Den Lab", com endereco fixo
# 192.168.250.10. O WSL (rede NAT) nao alcanca a VM direto, entao o Windows repassa 15986 (WinRM) e 23390 (RDP) para
# ela, aceitando so as redes do WSL (172.16.0.0/12). As senhas ficam em laboratorio-windows.txt, so para esta conta;
# o Den as leva para /opt/panthera-den/laboratorio.txt e apaga o arquivo.
#
# Para desfazer tudo: criar_vm.ps1 -Remover
param([switch]$Remover)

$ErrorActionPreference = "Stop"
$Pasta = "D:\PantheraDen\windows"
$Baixado = Join-Path $Pasta "server2025-eval.vhdx"
$Disco = Join-Path $Pasta "den-lab-windows.vhdx"
$Nome = "den-lab-windows"
$Switch = "Den Lab"
$IpHost = "192.168.250.1"
$IpVm = "192.168.250.10"
$MacInternet = "00155DDE0001"
$MacLab = "00155DDE0002"
$Portas = @{ 15986 = 5986; 23390 = 3389 }
$Regra = "Panthera Den - laboratorio Windows"

function Sair-Sem-Admin {
    $eu = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Rode no PowerShell como administrador."
    }
}

function Remover-Tudo {
    if (Get-VM -Name $Nome -ErrorAction SilentlyContinue) {
        Stop-VM -Name $Nome -TurnOff -Force -ErrorAction SilentlyContinue
        Remove-VM -Name $Nome -Force
    }
    foreach ($p in $Portas.Keys) { netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$p | Out-Null }
    Get-NetFirewallRule -DisplayName $Regra -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    # O caminho da VM ao Den, do agente do EPM (ligar_den.ps1).
    netsh interface portproxy delete v4tov4 listenaddress=$IpHost listenport=8443 2>$null | Out-Null
    Get-NetFirewallRule -DisplayName "Panthera Den - agente do EPM na VM" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue) { Remove-VMSwitch -Name $Switch -Force }
    Remove-Item -Force -ErrorAction SilentlyContinue $Disco, $Baixado, (Join-Path $Pasta "laboratorio-windows.txt")
    Write-Host "Laboratorio Windows removido (VM, disco, switch, repasses e regra do firewall)."
}

function Senha {
    # Maiuscula, minuscula, numero e simbolo, sem aspas nem caracteres que o PowerShell ou o XML interpretem.
    $letras = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".ToCharArray()
    $simbolos = "!#%*-_=+.".ToCharArray()
    $r = [Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] 18
    $r.GetBytes($b)
    $s = -join ($b | ForEach-Object { $letras[$_ % $letras.Length] })
    return "Den" + $s + $simbolos[$b[0] % $simbolos.Length] + "7a"
}

Sair-Sem-Admin
if ($Remover) { Remover-Tudo; return }
if (Get-VM -Name $Nome -ErrorAction SilentlyContinue) { throw "A VM $Nome ja existe. Para recriar: criar_vm.ps1 -Remover, e baixe a imagem de novo." }
if (-not (Test-Path $Disco)) {
    if (-not (Test-Path $Baixado)) { throw "Nao achei $Baixado." }
    Move-Item $Baixado $Disco
}

$Admin = Senha; $Gerenciada = Senha; $Outras = Senha

# --- Resposta da instalacao e script de primeiro boot, gravados dentro do disco ---
$unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>DEN-LAB-WIN</ComputerName>
      <TimeZone>E. South America Standard Time</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <OOBE><HideEULAPage>true</HideEULAPage><SkipMachineOOBE>true</SkipMachineOOBE><ProtectYourPC>3</ProtectYourPC></OOBE>
      <UserAccounts><AdministratorPassword><Value>$Admin</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts>
    </component>
  </settings>
</unattend>
"@

$primeiroBoot = @"
`$ErrorActionPreference = 'Continue'
Start-Transcript -Path C:\Windows\Setup\Scripts\den.log
`$lab = Get-NetAdapter | Where-Object { `$_.MacAddress -eq '00-15-5D-DE-00-02' }
New-NetIPAddress -InterfaceIndex `$lab.ifIndex -IPAddress $IpVm -PrefixLength 24
net accounts /minpwage:0 /maxpwage:unlimited /uniquepw:0 /lockoutthreshold:0
function Conta(`$nome, `$senha, `$grupos) {
    New-LocalUser -Name `$nome -Password (ConvertTo-SecureString `$senha -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires
    foreach (`$g in `$grupos) { Add-LocalGroupMember -SID `$g -Member `$nome }
}
# Administrators 544, Backup Operators 551, Remote Desktop Users 555, Remote Management Users 580
Conta 'den-gerenciada' '$Gerenciada' @('S-1-5-32-544')
Conta 'suporte' '$Outras' @('S-1-5-32-544')
Conta 'svc-app' '$Outras' @('S-1-5-32-551')
Conta 'joao' '$Outras' @('S-1-5-32-555')
New-Service -Name DenApp -DisplayName 'Den App (laboratorio)' -BinaryPathName 'C:\Windows\System32\svchost.exe -k DenApp' -StartupType Manual ``
  -Credential (New-Object PSCredential('.\svc-app', (ConvertTo-SecureString '$Outras' -AsPlainText -Force)))
New-ItemProperty -Path HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force
Enable-PSRemoting -Force -SkipNetworkProfileCheck
`$cert = New-SelfSignedCertificate -DnsName 'den-lab-windows' -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(3)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint `$cert.Thumbprint -Force
Get-ChildItem WSMan:\localhost\Listener | Where-Object { `$_.Keys -contains 'Transport=HTTP' } | Remove-Item -Recurse -Force
New-NetFirewallRule -DisplayName 'WinRM HTTPS' -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow -Profile Any
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
cscript //B C:\Windows\System32\slmgr.vbs /ato
Remove-Item -Force C:\Windows\Panther\unattend.xml -ErrorAction SilentlyContinue
Stop-Transcript
Remove-Item -Force C:\Windows\Setup\Scripts\den.ps1
"@

Write-Host "Preparando o disco..."
$montado = Mount-VHD -Path $Disco -Passthru | Get-Disk
try {
    $geracao = if ($montado.PartitionStyle -eq "GPT") { 2 } else { 1 }
    $windows = Get-Partition -DiskNumber $montado.Number | Get-Volume | Where-Object { $_.DriveLetter -and (Test-Path "$($_.DriveLetter):\Windows\System32") } | Select-Object -First 1
    if (-not $windows) {
        $p = Get-Partition -DiskNumber $montado.Number | Sort-Object Size -Descending | Select-Object -First 1
        $p | Add-PartitionAccessPath -AssignDriveLetter
        $windows = $p | Get-Volume
    }
    $raiz = "$($windows.DriveLetter):\"
    New-Item -ItemType Directory -Force "$raiz\Windows\Panther", "$raiz\Windows\Setup\Scripts" | Out-Null
    Set-Content -Path "$raiz\Windows\Panther\unattend.xml" -Value $unattend -Encoding UTF8
    Set-Content -Path "$raiz\Windows\Setup\Scripts\den.ps1" -Value $primeiroBoot -Encoding UTF8
    Set-Content -Path "$raiz\Windows\Setup\Scripts\SetupComplete.cmd" -Value "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Setup\Scripts\den.ps1" -Encoding ASCII
} finally {
    Dismount-VHD -Path $Disco
}

Write-Host "Criando a rede e a VM (geracao $geracao)..."
if (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name $Switch -SwitchType Internal | Out-Null
    New-NetIPAddress -InterfaceAlias "vEthernet ($Switch)" -IPAddress $IpHost -PrefixLength 24 | Out-Null
}
New-VM -Name $Nome -Generation $geracao -MemoryStartupBytes 4GB -VHDPath $Disco -Path $Pasta -SwitchName "Default Switch" | Out-Null
Set-VM -Name $Nome -ProcessorCount 2 -StaticMemory -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown
Get-VMNetworkAdapter -VMName $Nome | Set-VMNetworkAdapter -StaticMacAddress $MacInternet
Add-VMNetworkAdapter -VMName $Nome -SwitchName $Switch -StaticMacAddress $MacLab

foreach ($p in $Portas.Keys) {
    netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=$p 2>$null | Out-Null
    netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=$p connectaddress=$IpVm connectport=$($Portas[$p]) | Out-Null
}
Get-NetFirewallRule -DisplayName $Regra -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $Regra -Direction Inbound -Protocol TCP -LocalPort ([int[]]$Portas.Keys) -RemoteAddress 172.16.0.0/12 -Action Allow | Out-Null

$arquivo = Join-Path $Pasta "laboratorio-windows.txt"
Set-Content -Path $arquivo -Encoding ASCII -Value @"
Windows (Hyper-V den-lab-windows): WinRM HTTPS 15986, RDP 23390, no IP do Windows visto pelo WSL
Senha do Windows (den-gerenciada): $Gerenciada
Senha do Administrator do Windows: $Admin
Senha das outras contas do Windows (suporte, svc-app, joao): $Outras
"@
icacls $arquivo /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null

Start-VM -Name $Nome
Write-Host "VM ligada. Esperando o Windows terminar a instalacao e abrir o WinRM (uns 5 a 15 minutos)..."
$ate = (Get-Date).AddMinutes(25)
while ((Get-Date) -lt $ate) {
    if ((Test-NetConnection -ComputerName $IpVm -Port 5986 -WarningAction SilentlyContinue).TcpTestSucceeded) {
        Write-Host "Pronto: WinRM respondendo em ${IpVm}:5986. Pode avisar o Claude."
        return
    }
    Start-Sleep -Seconds 20
}
Write-Host "O WinRM ainda nao respondeu. Abra a VM no Gerenciador do Hyper-V para ver onde parou, e avise o Claude."
