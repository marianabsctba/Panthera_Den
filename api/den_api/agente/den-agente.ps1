<#
Agente do EPM do Panthera Den para Windows (PowerShell 5.1, que já vem no Windows; nada para baixar além deste arquivo).

Instalar, no PowerShell como administrador:

    Invoke-WebRequest https://den.empresa.com/api/v1/epm/agente.ps1 -OutFile den-agente.ps1
    powershell -ExecutionPolicy Bypass -File .\den-agente.ps1 instalar -Endereco https://den.empresa.com -Chave den_inst_...
    (com -Autoridade arquivo.crt quando o certificado do Den não for de uma autoridade pública; só ele passa a valer)

O que ele faz, como o agente do Linux faz com o sudo:
- roda como SYSTEM numa tarefa agendada (\PantheraDen\agente) e, a cada volta, busca a política no Den;
- no modo aplicar, tira do grupo Administradores as contas que não são exceção (o Administrator embutido e os grupos,
  como Domain Admins, ficam), guarda de quem tirou e devolve quando o modo volta a observar ou a máquina é desligada;
- para cada conta da máquina, cria uma tarefa (\PantheraDen\elevar-<SID>) que roda como SYSTEM e que só aquela conta
  pode disparar. O den-elevar escreve o comando na pasta só da conta e dispara a tarefa; a tarefa confere de novo,
  aqui, se uma regra ou um pedido aprovado libera aquele comando para aquela conta e só então o roda;
- conta ao Den quem é administrador, de quem tirou, e cada uso: permitido (pela regra ou pelo pedido) ou negado.

Quem pede é a conta dona da pasta e do arquivo do pedido (o Windows diz, não o que ela escreve). O comando roda fora da
sessão da pessoa, sem janela: é para instalar, mexer em serviço, rodar uma ferramenta, não para abrir programa com tela.

Usar, como a própria pessoa:

    den-elevar C:\Windows\System32\sc.exe stop Spooler
    den-elevar -Motivo "trocar o driver da impressora, chamado 4410" C:\Windows\System32\pnputil.exe /enum-drivers
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)][ValidateSet("instalar", "servir", "executar", "elevar", "desinstalar")][string]$Acao = "servir",
    [string]$Endereco,
    [string]$Chave,
    [string]$Autoridade,
    [string]$Nome = $env:COMPUTERNAME,
    [string]$Sid,
    [string]$Motivo,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Comando
)

$ErrorActionPreference = "Stop"
$VERSAO = "1.0.0"
$RAIZ = Join-Path $env:ProgramData "PantheraDen"
$PRIVADO = Join-Path $RAIZ "privado"
$PEDIDOS = Join-Path $RAIZ "pedidos"
$SCRIPT = Join-Path $RAIZ "den-agente.ps1"
$ARQ_PONTE = Join-Path $RAIZ "den-elevar.ps1"
$ARQ_ATALHO = Join-Path $env:SystemRoot "den-elevar.cmd"
$ARQ_CONFIG = Join-Path $PRIVADO "config.json"
$ARQ_POLITICA = Join-Path $PRIVADO "politica.json"
$ARQ_REMOVIDOS = Join-Path $PRIVADO "removidos.json"
$ARQ_EVENTOS = Join-Path $PRIVADO "eventos.jsonl"
$ARQ_ENVIADO = Join-Path $PRIVADO "enviado.txt"
$PASTA_DAS_TAREFAS = "\PantheraDen"
$ADMINISTRADORES = "S-1-5-32-544"
$POWERSHELL = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
# As mesmas conferências da API, refeitas aqui antes de rodar qualquer coisa.
$RE_PROGRAMA = '^([A-Za-z]:\\(?:[A-Za-z0-9 ._()+-]+\\)*[A-Za-z0-9 ._()+-]+?\.(?:exe|com))(?:\s+(.*))?$'
$RE_ARGUMENTO = '^[A-Za-z0-9._/@+:=\\,*?-]{1,200}$'
$LIMITE_DA_SAIDA = 65536

# ------------------------------------------------------------------ TLS e o Den

$TLS_DO_DEN = @"
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class DenTls {
    public static X509Certificate2 Autoridade;
    // Com a autoridade do Den, só ela vale (e o nome tem de bater); sem ela, a conferência normal do Windows.
    public static bool Conferir(object remetente, X509Certificate certificado, X509Chain cadeia, SslPolicyErrors erros) {
        if (Autoridade == null) return erros == SslPolicyErrors.None;
        if ((erros & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 || certificado == null) return false;
        var nova = new X509Chain();
        nova.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        nova.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        nova.ChainPolicy.ExtraStore.Add(Autoridade);
        if (cadeia != null) foreach (var e in cadeia.ChainElements) nova.ChainPolicy.ExtraStore.Add(e.Certificate);
        if (!nova.Build(new X509Certificate2(certificado))) return false;
        var raiz = nova.ChainElements[nova.ChainElements.Count - 1].Certificate;
        return raiz.Thumbprint == Autoridade.Thumbprint;
    }
    public static void Ligar() {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Conferir);
    }
}
"@

function Ler-Json($arquivo, $padrao) {
    if (Test-Path -LiteralPath $arquivo) { return [IO.File]::ReadAllText($arquivo, [Text.Encoding]::UTF8) | ConvertFrom-Json }
    return $padrao
}

function Gravar-Json($arquivo, $valor) {
    $temporario = "$arquivo.novo"
    [IO.File]::WriteAllText($temporario, (ConvertTo-Json -InputObject $valor -Depth 8 -Compress), (New-Object Text.UTF8Encoding $false))
    Move-Item -LiteralPath $temporario -Destination $arquivo -Force
}

function Ligar-Tls($config) {
    if (-not ("DenTls" -as [type])) { Add-Type -TypeDefinition $TLS_DO_DEN }
    if ($config.autoridade) { [DenTls]::Autoridade = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($config.autoridade)) }
    [DenTls]::Ligar()
}

function Chamar-Den($config, $metodo, $caminho, $corpo) {
    $parametros = @{ Method = $metodo; Uri = "$($config.endereco)$caminho"; UseBasicParsing = $true; TimeoutSec = 30; Headers = @{} }
    if ($config.credencial) { $parametros.Headers["Authorization"] = "Bearer $($config.credencial)" }
    if ($null -ne $corpo) {
        $parametros.Body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $corpo -Depth 8 -Compress))
        $parametros.ContentType = "application/json; charset=utf-8"
    }
    return Invoke-RestMethod @parametros
}

function Codigo-Http($erro) {
    $resposta = $erro.Exception.Response
    if ($resposta) { return [int]$resposta.StatusCode }
    return 0
}

function Detalhe-Http($erro) {
    # No PowerShell 5.1, o corpo da resposta de erro fica no ErrorDetails (o fluxo já foi lido).
    if ($erro.ErrorDetails -and $erro.ErrorDetails.Message) {
        try { return ($erro.ErrorDetails.Message | ConvertFrom-Json).detail } catch { return $erro.ErrorDetails.Message }
    }
    try {
        $leitor = New-Object IO.StreamReader($erro.Exception.Response.GetResponseStream())
        $texto = $leitor.ReadToEnd()
        return ($texto | ConvertFrom-Json).detail
    } catch { return $erro.Exception.Message }
}

# ------------------------------------------------------------------ contas e pastas

function Conta-Do-Sid($sid) {
    $nome = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value
    # Conta local aparece sem o nome da máquina, como na regra (joao); a do domínio, com ele (EMPRESA\joao).
    if ($nome -like "$env:COMPUTERNAME\*") { return $nome.Substring($env:COMPUTERNAME.Length + 1) }
    return $nome
}

function Grupos-Do-Sid($sid) {
    $grupos = @()
    foreach ($g in Get-LocalGroup) {
        try {
            if (@(Get-LocalGroupMember -SID $g.SID -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid }).Count) { $grupos += $g.Name }
        } catch { }
    }
    return @($grupos)
}

function Acesso($sid, $direitos, $heranca, $propagacao) {
    $id = New-Object Security.Principal.SecurityIdentifier $sid
    return New-Object Security.AccessControl.FileSystemAccessRule($id, $direitos, $heranca, $propagacao, "Allow")
}

function Proteger-Pasta($pasta, $extras) {
    # Só SYSTEM e Administradores mandam; o resto, só o que for dado aqui. Nada herdado de cima.
    if (-not (Test-Path -LiteralPath $pasta)) { New-Item -ItemType Directory -Path $pasta | Out-Null }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier "S-1-5-32-544"))
    $acl.AddAccessRule((Acesso "S-1-5-18" "FullControl" "ContainerInherit,ObjectInherit" "None"))
    $acl.AddAccessRule((Acesso "S-1-5-32-544" "FullControl" "ContainerInherit,ObjectInherit" "None"))
    foreach ($e in $extras) { $acl.AddAccessRule($e) }
    Set-Acl -LiteralPath $pasta -AclObject $acl
}

function Pasta-Da-Conta($sid) {
    # A conta grava e apaga os arquivos de dentro, mas não a pasta: assim ela não a troca por um atalho para outro lugar.
    $pasta = Join-Path $PEDIDOS $sid
    Proteger-Pasta $pasta @(
        (Acesso $sid "ReadAndExecute, CreateFiles" "None" "None"),
        (Acesso $sid "Modify" "ObjectInherit" "InheritOnly"))
    return $pasta
}

# ------------------------------------------------------------------ tarefas

function Pasta-De-Tarefas($servico) {
    try { return $servico.GetFolder($PASTA_DAS_TAREFAS) } catch { return $servico.GetFolder("\").CreateFolder("PantheraDen") }
}

function Registrar-Tarefa($nome, $argumentos, $sddl, [switch]$NoBoot) {
    $servico = New-Object -ComObject Schedule.Service
    $servico.Connect()
    $pasta = Pasta-De-Tarefas $servico
    $definicao = $servico.NewTask(0)
    $definicao.RegistrationInfo.Description = "Panthera Den: EPM"
    $definicao.RegistrationInfo.Author = "Panthera Den"
    $definicao.Principal.UserId = "S-1-5-18"
    $definicao.Principal.LogonType = 5
    $definicao.Principal.RunLevel = 1
    $definicao.Settings.Hidden = $true
    $definicao.Settings.DisallowStartIfOnBatteries = $false
    $definicao.Settings.StopIfGoingOnBatteries = $false
    $definicao.Settings.StartWhenAvailable = $true
    if ($NoBoot) {
        $definicao.Triggers.Create(8) | Out-Null
        $definicao.Settings.ExecutionTimeLimit = "PT0S"
        $definicao.Settings.MultipleInstances = 2
        $definicao.Settings.RestartInterval = "PT1M"
        $definicao.Settings.RestartCount = 999
    } else {
        $definicao.Settings.ExecutionTimeLimit = "PT15M"
        $definicao.Settings.MultipleInstances = 1
    }
    $acao = $definicao.Actions.Create(0)
    $acao.Path = $POWERSHELL
    $acao.Arguments = $argumentos
    $acao.WorkingDirectory = Join-Path $env:SystemRoot "System32"
    $pasta.RegisterTaskDefinition($nome, $definicao, 6, "SYSTEM", $null, 5, $sddl) | Out-Null
}

function Tarefas-Da-Pasta() {
    $servico = New-Object -ComObject Schedule.Service
    $servico.Connect()
    try { return @($servico.GetFolder($PASTA_DAS_TAREFAS).GetTasks(1)) } catch { return @() }
}

function Apagar-Tarefa($nome) {
    $servico = New-Object -ComObject Schedule.Service
    $servico.Connect()
    try { $servico.GetFolder($PASTA_DAS_TAREFAS).DeleteTask($nome, 0) } catch { }
}

function Contas-Da-Maquina() {
    # Toda conta que já entrou na máquina (perfil) e as locais ativas. O Administrator embutido não precisa pedir.
    $sids = @{}
    foreach ($chave in Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") {
        if ($chave.PSChildName -match '^S-1-5-21-[\d-]+$') { $sids[$chave.PSChildName] = $true }
    }
    foreach ($u in Get-LocalUser | Where-Object { $_.Enabled }) { $sids[$u.SID.Value] = $true }
    return @($sids.Keys | Where-Object { $_ -notmatch '-500$' })
}

function Preparar-Contas() {
    $argumentos = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$SCRIPT`" executar -Sid "
    $existentes = @{}
    foreach ($t in Tarefas-Da-Pasta) { if ($t.Name -like "elevar-*") { $existentes[$t.Name] = $true } }
    $contas = Contas-Da-Maquina
    foreach ($sid in $contas) {
        Pasta-Da-Conta $sid | Out-Null
        $nome = "elevar-$sid"
        if (-not $existentes.ContainsKey($nome)) {
            # A conta lê e dispara a tarefa; só SYSTEM e os administradores a mudam.
            Registrar-Tarefa $nome ($argumentos + $sid) "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;$sid)"
        }
        $existentes.Remove($nome)
    }
    foreach ($sobra in $existentes.Keys) {
        Apagar-Tarefa $sobra
        Remove-Item -LiteralPath (Join-Path $PEDIDOS $sobra.Substring(7)) -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ------------------------------------------------------------------ administradores

function Administradores() {
    return @(Get-LocalGroupMember -SID $ADMINISTRADORES | ForEach-Object {
        $nome = $_.Name
        if ($nome -like "$env:COMPUTERNAME\*") { $nome = $nome.Substring($env:COMPUTERNAME.Length + 1) }
        [pscustomobject]@{ nome = $nome; sid = $_.SID.Value; grupo = ($_.ObjectClass -match "Group|Grupo") }
    })
}

function E-Excecao($nome, $excecoes) {
    foreach ($e in @($excecoes)) { if ($nome -ieq $e -or $nome -ilike "*\$e") { return $true } }
    return $false
}

function Aplicar-Administradores($modo, $excecoes) {
    $removidos = @(Ler-Json $ARQ_REMOVIDOS @())
    if ($modo -eq "aplicar") {
        foreach ($a in Administradores) {
            # O Administrator embutido e os grupos (Domain Admins) ficam: tirá-los pode trancar a máquina.
            if ($a.grupo -or $a.sid -match '-500$' -or (E-Excecao $a.nome $excecoes)) { continue }
            Remove-LocalGroupMember -SID $ADMINISTRADORES -Member $a.sid
            $removidos = @($removidos | Where-Object { $_.sid -ne $a.sid }) + @([pscustomobject]@{ nome = $a.nome; sid = $a.sid })
        }
    }
    # Quem virou exceção, ou tudo quando o modo volta a observar, recebe o grupo de volta.
    $ficam = @()
    foreach ($r in $removidos) {
        if ($modo -ne "aplicar" -or (E-Excecao $r.nome $excecoes)) {
            try { Add-LocalGroupMember -SID $ADMINISTRADORES -Member $r.sid -ErrorAction Stop } catch { if ($_.Exception.Message -notmatch "already|já") { $ficam += $r; continue } }
        } else { $ficam += $r }
    }
    Gravar-Json $ARQ_REMOVIDOS @($ficam)
    return @($ficam)
}

# ------------------------------------------------------------------ eventos

function Anotar-Evento($usuario, $comando, $resultado, $origem, $origemId, $motivo) {
    $evento = [ordered]@{ chave = [guid]::NewGuid().ToString("N"); momento = (Get-Date).ToUniversalTime().ToString("o"); usuario = $usuario
                          comando = $comando; resultado = $resultado; origem = $origem; origem_id = $origemId; motivo = $motivo }
    $linha = (ConvertTo-Json -InputObject $evento -Compress) + "`n"
    $trava = New-Object Threading.Mutex($false, "Global\PantheraDenEventos")
    [void]$trava.WaitOne(10000)
    try { [IO.File]::AppendAllText($ARQ_EVENTOS, $linha, (New-Object Text.UTF8Encoding $false)) } finally { $trava.ReleaseMutex() }
}

function Eventos-A-Enviar() {
    if (-not (Test-Path -LiteralPath $ARQ_EVENTOS)) { return @(), 0 }
    $desde = 0
    if (Test-Path -LiteralPath $ARQ_ENVIADO) { $desde = [long](Get-Content -LiteralPath $ARQ_ENVIADO -Raw) }
    $bytes = [IO.File]::ReadAllBytes($ARQ_EVENTOS)
    if ($desde -gt $bytes.Length) { $desde = 0 }
    # Só linhas inteiras: a que está sendo escrita fica para a próxima volta.
    $fim = [Array]::LastIndexOf($bytes, [byte]10)
    if ($fim -lt $desde) { return @(), $desde }
    $texto = [Text.Encoding]::UTF8.GetString($bytes, [int]$desde, [int]($fim + 1 - $desde))
    $lista = @($texto -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 500 | ForEach-Object { $_ | ConvertFrom-Json })
    if ($lista.Count -eq 500) {
        # Mais de 500: manda estes e marca até o fim da 500ª linha.
        $ate = $desde; $n = 0
        for ($i = [int]$desde; $i -le $fim; $i++) { if ($bytes[$i] -eq 10) { $n++; if ($n -eq 500) { $ate = $i + 1; break } } }
        return $lista, $ate
    }
    return $lista, ($fim + 1)
}

# ------------------------------------------------------------------ a política, aqui

function Bate-Comando($padrao, $comando) {
    # Como no sudo: sem argumentos no padrão, só o comando sem argumentos; o * final aceita qualquer coisa.
    return $comando.ToLowerInvariant() -like $padrao.ToLowerInvariant()
}

function Bate-Usuario($usuarios, $usuario, $grupos) {
    foreach ($u in @($usuarios)) {
        if ($u -eq "*" -or $u -ieq $usuario) { return $true }
        if ($u.StartsWith("%") -and (@($grupos) -icontains $u.Substring(1))) { return $true }
    }
    return $false
}

function Normalizar($tokens) {
    $texto = (@($tokens) -join " ").Trim()
    if ($texto -notmatch $RE_PROGRAMA) { throw "O comando começa pelo caminho completo do programa (.exe), como C:\Windows\System32\sc.exe." }
    $programa = $Matches[1]
    $resto = @()
    if ($Matches[2]) { $resto = @($Matches[2] -split '\s+' | Where-Object { $_ }) }
    if ($programa -match '\\\.\.\\' -or $resto.Count -gt 30) { throw "Comando inválido." }
    foreach ($a in $resto) {
        if ($a -notmatch $RE_ARGUMENTO -or $a.Contains("*") -or $a.Contains("?")) { throw "O argumento '$a' tem um caractere que não vale aqui." }
    }
    return (@($programa) + $resto) -join " "
}

function Quem-Libera($politica, $usuario, $grupos, $comando) {
    foreach ($r in @($politica.regras)) {
        if ((Bate-Usuario $r.usuarios $usuario $grupos) -and (Bate-Comando $r.comando $comando)) { return @{ origem = "regra"; id = $r.id; nome = $r.nome } }
    }
    $agora = (Get-Date).ToUniversalTime()
    foreach ($c in @($politica.concessoes)) {
        if ($c.usuario -ieq $usuario -and $c.comando -ieq $comando -and ([DateTime]::Parse($c.ate_iso).ToUniversalTime() -gt $agora)) {
            return @{ origem = "pedido"; id = $c.id; nome = "pedido aprovado" }
        }
    }
    return $null
}

function Rodar($comando) {
    $null = $comando -match $RE_PROGRAMA
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Matches[1]
    $info.Arguments = if ($Matches[2]) { ($Matches[2] -split '\s+' | Where-Object { $_ }) -join " " } else { "" }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = Join-Path $env:SystemRoot "System32"
    $processo = [Diagnostics.Process]::Start($info)
    $saida = $processo.StandardOutput.ReadToEndAsync()
    $erros = $processo.StandardError.ReadToEndAsync()
    if (-not $processo.WaitForExit(14 * 60 * 1000)) { $processo.Kill(); throw "O comando passou de 14 minutos e foi encerrado." }
    $processo.WaitForExit()
    $s = $saida.Result; $e = $erros.Result
    if ($s.Length -gt $LIMITE_DA_SAIDA) { $s = $s.Substring(0, $LIMITE_DA_SAIDA) + "`n(saída cortada)" }
    if ($e.Length -gt $LIMITE_DA_SAIDA) { $e = $e.Substring(0, $LIMITE_DA_SAIDA) + "`n(saída cortada)" }
    return @{ codigo = $processo.ExitCode; saida = $s; erros = $e }
}

function Responder($pasta, $resposta) {
    # A pasta é da conta: o arquivo antigo sai e o novo só é criado se ainda não existir (nada de seguir um atalho dela).
    $arquivo = Join-Path $pasta "resultado.json"
    Remove-Item -LiteralPath $arquivo -Force -ErrorAction SilentlyContinue
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes((ConvertTo-Json -InputObject $resposta -Depth 6 -Compress))
    $fluxo = New-Object IO.FileStream($arquivo, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fluxo.Write($bytes, 0, $bytes.Length) } finally { $fluxo.Close() }
}

function Executar($sid) {
    if ($sid -notmatch '^S-1-5-21-[\d-]+$') { throw "conta inválida" }
    $pasta = Join-Path $PEDIDOS $sid
    $arquivo = Join-Path $pasta "pedido.json"
    $item = Get-Item -LiteralPath $arquivo -Force -ErrorAction SilentlyContinue
    if (-not $item) { return }
    # O pedido tem de ser um arquivo comum, criado pela própria conta.
    $dono = (Get-Acl -LiteralPath $arquivo).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $dono -ne $sid -or $item.Length -gt 16384) {
        Remove-Item -LiteralPath $arquivo -Force
        return
    }
    $pedido = [IO.File]::ReadAllText($arquivo, [Text.Encoding]::UTF8) | ConvertFrom-Json
    Remove-Item -LiteralPath $arquivo -Force
    $usuario = Conta-Do-Sid $sid
    $grupos = Grupos-Do-Sid $sid
    try { $comando = Normalizar $pedido.comando } catch { Responder $pasta @{ permitido = $false; mensagem = $_.Exception.Message }; return }
    $config = Ler-Json $ARQ_CONFIG $null
    if ($pedido.motivo) {
        Ligar-Tls $config
        try {
            $r = Chamar-Den $config "POST" "/api/v1/epm/pedidos" @{ usuario = $usuario; grupos = @($grupos); comando = $comando; motivo = [string]$pedido.motivo }
            Responder $pasta @{ pedido = $r.id; estado = $r.estado; mensagem = "Pedido $($r.id) enviado ao Den ($($r.estado)). Quando aprovarem, rode o mesmo comando de novo, sem o -Motivo." }
        } catch {
            Responder $pasta @{ permitido = $false; mensagem = "O Den recusou o pedido: $(Detalhe-Http $_)" }
        }
        return
    }
    $politica = Ler-Json $ARQ_POLITICA $null
    $libera = if ($politica) { Quem-Libera $politica $usuario $grupos $comando } else { $null }
    if (-not $libera) {
        Anotar-Evento $usuario $comando "negado" $null $null "sem regra nem pedido aprovado"
        Responder $pasta @{ permitido = $false; mensagem = "Não liberado para $usuario nesta máquina. Para pedir: den-elevar -Motivo `"por quê`" $comando" }
        return
    }
    Anotar-Evento $usuario $comando "permitido" $libera.origem $libera.id $null
    try {
        $r = Rodar $comando
        Responder $pasta @{ permitido = $true; por = $libera.nome; codigo = $r.codigo; saida = $r.saida; erros = $r.erros }
    } catch {
        Responder $pasta @{ permitido = $true; por = $libera.nome; codigo = 1; saida = ""; erros = $_.Exception.Message }
    }
}

# ------------------------------------------------------------------ o lado da pessoa

function Ler-Linha($linha) {
    # A linha como a pessoa escreveu (o den-elevar.cmd passa inteira, para o PowerShell não ler -a do comando como
    # parâmetro deste script): [-Motivo "por quê"] "C:\Program Files\...\programa.exe" argumentos.
    $motivo = $null
    if ($linha -match '^\s*-Motivo\s+"([^"]*)"\s*(.*)$' -or $linha -match '^\s*-Motivo\s+(\S+)\s*(.*)$') { $motivo = $Matches[1]; $linha = $Matches[2] }
    $linha = $linha.Trim()
    if ($linha -match '^"([^"]+)"\s*(.*)$') { $programa = $Matches[1]; $resto = $Matches[2] }
    elseif ($linha -match '^(\S+)\s*(.*)$') { $programa = $Matches[1]; $resto = $Matches[2] }
    else { return @{ motivo = $motivo; comando = @() } }
    return @{ motivo = $motivo; comando = @($programa) + @($resto -split '\s+' | Where-Object { $_ }) }
}

function Elevar() {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $pasta = Join-Path $PEDIDOS $sid
    if ($null -ne $env:DEN_ELEVAR) {
        $lido = Ler-Linha $env:DEN_ELEVAR
        $Comando = $lido.comando
        $Motivo = $lido.motivo
    }
    if (-not @($Comando).Count) {
        Write-Host "Uso: den-elevar [-Motivo `"por quê`"] C:\caminho\programa.exe argumentos"
        exit 2
    }
    if (-not (Test-Path -LiteralPath $pasta)) {
        Write-Host "O agente do Den ainda não preparou esta conta nesta máquina. Tente de novo em alguns segundos."
        exit 3
    }
    $resultado = Join-Path $pasta "resultado.json"
    Remove-Item -LiteralPath $resultado -Force -ErrorAction SilentlyContinue
    $corpo = @{ comando = @($Comando); motivo = $Motivo }
    [IO.File]::WriteAllText((Join-Path $pasta "pedido.json"), (ConvertTo-Json -InputObject $corpo -Compress), (New-Object Text.UTF8Encoding $false))
    $servico = New-Object -ComObject Schedule.Service
    $servico.Connect()
    $servico.GetFolder($PASTA_DAS_TAREFAS).GetTask("elevar-$sid").Run($null) | Out-Null
    $ate = (Get-Date).AddMinutes(15)
    while (-not (Test-Path -LiteralPath $resultado) -and (Get-Date) -lt $ate) { Start-Sleep -Milliseconds 300 }
    Start-Sleep -Milliseconds 200
    if (-not (Test-Path -LiteralPath $resultado)) { Write-Host "O agente não respondeu."; exit 4 }
    $r = [IO.File]::ReadAllText($resultado, [Text.Encoding]::UTF8) | ConvertFrom-Json
    Remove-Item -LiteralPath $resultado -Force -ErrorAction SilentlyContinue
    if ($r.mensagem) { Write-Host $r.mensagem }
    if ($r.saida) { [Console]::Out.Write($r.saida) }
    if ($r.erros) { [Console]::Error.Write($r.erros) }
    if ($r.permitido -eq $false) { exit 5 }
    if ($null -ne $r.codigo) { exit [int]$r.codigo }
    exit 0
}

# ------------------------------------------------------------------ o agente

function Desligar() {
    # Desligada na console: devolve o grupo a quem tirou, apaga as tarefas e o atalho, e para.
    foreach ($r in @(Ler-Json $ARQ_REMOVIDOS @())) { try { Add-LocalGroupMember -SID $ADMINISTRADORES -Member $r.sid -ErrorAction Stop } catch { } }
    foreach ($t in Tarefas-Da-Pasta) { if ($t.Name -ne "agente") { Apagar-Tarefa $t.Name } }
    Remove-Item -LiteralPath $ARQ_ATALHO -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $PEDIDOS -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $PRIVADO -Recurse -Force -ErrorAction SilentlyContinue
    Apagar-Tarefa "agente"
    Remove-Item -LiteralPath $RAIZ -Recurse -Force -ErrorAction SilentlyContinue
}

function Volta($config) {
    $erro = $null
    try {
        $politica = Chamar-Den $config "GET" "/api/v1/epm/politica" $null
    } catch {
        if ((Codigo-Http $_) -eq 410) { Desligar; exit 0 }
        throw
    }
    Gravar-Json $ARQ_POLITICA $politica
    $removidos = @()
    try {
        $removidos = Aplicar-Administradores $politica.modo $politica.excecoes
        Preparar-Contas
    } catch { $erro = "$($_.Exception.Message)" }
    $lista, $ate = Eventos-A-Enviar
    $sistema = (Get-CimInstance Win32_OperatingSystem)
    $relato = @{
        sistema = "$($sistema.Caption) $($sistema.Version)"; versao = $VERSAO; erro = $erro
        aplicada = "$(@($politica.regras).Count) regra(s), $(@($politica.concessoes).Count) elevação(ões)"
        administradores = @(Administradores | ForEach-Object { $_.nome }); removidos = @($removidos | ForEach-Object { $_.nome }); eventos = @($lista)
    }
    try {
        Chamar-Den $config "POST" "/api/v1/epm/relato" $relato | Out-Null
        [IO.File]::WriteAllText($ARQ_ENVIADO, [string]$ate)
    } catch {
        if ((Codigo-Http $_) -eq 410) { Desligar; exit 0 }
        throw
    }
    return [int]$politica.intervalo
}

function Servir() {
    $config = Ler-Json $ARQ_CONFIG $null
    if (-not $config) { throw "O agente não está instalado: rode instalar." }
    Ligar-Tls $config
    while ($true) {
        $intervalo = 10
        # A última coisa que a volta devolve é o intervalo pedido pelo Den.
        try { $intervalo = [int](@(Volta $config)[-1]) } catch { Write-Host "volta com erro: $($_.Exception.Message)" }
        if ($intervalo -lt 5) { $intervalo = 10 }
        Start-Sleep -Seconds $intervalo
    }
}

function Exigir-Administrador() {
    $eu = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $eu.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Rode no PowerShell como administrador." }
}

function Instalar() {
    Exigir-Administrador
    if (-not $Endereco -or -not $Chave) { throw "Informe -Endereco https://... e -Chave den_inst_..." }
    $Endereco = $Endereco.TrimEnd("/")
    if ($Endereco -notmatch '^https://') { throw "O endereço do Den tem de ser https://." }
    # A pasta do agente: todos leem (o den-elevar roda daqui), só SYSTEM e administradores mudam.
    Proteger-Pasta $RAIZ @((Acesso "S-1-5-32-545" "ReadAndExecute" "ContainerInherit,ObjectInherit" "None"))
    Proteger-Pasta $PRIVADO @()
    # Na pasta dos pedidos, cada conta só atravessa até a dela.
    Proteger-Pasta $PEDIDOS @((Acesso "S-1-5-32-545" "Traverse" "None" "None"))
    if ($PSCommandPath -ne $SCRIPT) { Copy-Item -LiteralPath $PSCommandPath -Destination $SCRIPT -Force }
    $config = Ler-Json $ARQ_CONFIG $null
    $novo = [ordered]@{ endereco = $Endereco; credencial = $null; autoridade = $null }
    if ($Autoridade) {
        $certificado = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path $Autoridade).Path
        $novo.autoridade = [Convert]::ToBase64String($certificado.RawData)
    }
    Ligar-Tls ([pscustomobject]$novo)
    $sistema = (Get-CimInstance Win32_OperatingSystem)
    $registro = @{ chave = $Chave; nome = $Nome; sistema = "$($sistema.Caption) $($sistema.Version)"; versao = $VERSAO; plataforma = "windows" }
    if ($config -and $config.credencial) { $registro.credencial_atual = $config.credencial }
    try {
        $r = Chamar-Den ([pscustomobject]$novo) "POST" "/api/v1/epm/registrar" $registro
    } catch { throw "O Den recusou o registro: $(Detalhe-Http $_)" }
    $novo.credencial = $r.credencial
    Gravar-Json $ARQ_CONFIG $novo
    # O den-elevar.cmd entrega a linha como o cmd recebeu (com as aspas que a pessoa pôs) a um script sem parâmetros,
    # que lê a própria linha de comando: assim nem o cmd nem o PowerShell interpretam o comando de quem pede.
    $ponte = @'
$linha = [Environment]::CommandLine
$marca = 'den-elevar.ps1"'
$i = $linha.IndexOf($marca, [StringComparison]::OrdinalIgnoreCase)
$env:DEN_ELEVAR = if ($i -ge 0) { $linha.Substring($i + $marca.Length) } else { "" }
& (Join-Path $PSScriptRoot 'den-agente.ps1') elevar
exit $LASTEXITCODE
'@
    [IO.File]::WriteAllText($ARQ_PONTE, $ponte, (New-Object Text.UTF8Encoding $true))
    $atalho = "@`"$POWERSHELL`" -NoProfile -ExecutionPolicy Bypass -File `"$ARQ_PONTE`" %*`r`n"
    [IO.File]::WriteAllText($ARQ_ATALHO, $atalho, [Text.Encoding]::ASCII)
    Registrar-Tarefa "agente" "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$SCRIPT`" servir" "D:P(A;;FA;;;SY)(A;;FA;;;BA)" -NoBoot
    $servico = New-Object -ComObject Schedule.Service
    $servico.Connect()
    $tarefa = $servico.GetFolder($PASTA_DAS_TAREFAS).GetTask("agente")
    try { $tarefa.Stop(0) } catch { }
    $tarefa.Run($null) | Out-Null
    Write-Host "Agente do Den instalado em $Nome (máquina $($r.estacao_id)). As contas podem usar o den-elevar em alguns segundos."
}

function Desinstalar() {
    Exigir-Administrador
    Desligar
    Write-Host "Agente do Den removido: o grupo Administradores voltou para quem o agente tinha tirado."
}

switch ($Acao) {
    "instalar" { Instalar }
    "servir" { Servir }
    "executar" { Executar $Sid }
    "elevar" { Elevar }
    "desinstalar" { Desinstalar }
}
