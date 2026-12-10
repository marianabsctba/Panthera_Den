"""Contas locais do Windows: entrar, trocar a senha e listar as contas privilegiadas da máquina, pelo WinRM em HTTPS.

A conta troca a própria senha com a atual (a mesma operação do Ctrl+Alt+Del, pelo provedor WinNT do ADSI), sem outra
conta de administrador. A senha nunca vai na linha de comando do PowerShell, que o Windows pode registrar (auditoria de
criação de processo, log de script block): o script vai sem segredo nenhum e as senhas seguem pela entrada padrão do
comando, dentro do TLS do WinRM. A autenticação é NTLM, sempre em HTTPS (porta 5986), conferindo o certificado da
máquina quando o cadastro pede.

O recurso é o servidor RDP do catálogo: o endereço é o da máquina, a porta do RDP fica para o bastion, e a porta do
WinRM, no cadastro, liga a troca e a descoberta. Para a troca valer várias vezes ao dia, a política de senha da máquina
não pode ter idade mínima (net accounts /minpwage:0, ou a GPO equivalente).
"""

import base64
import json

import requests
from winrm.exceptions import InvalidCredentialsError, WinRMError, WinRMOperationTimeoutError, WinRMTransportError
from winrm.protocol import Protocol

TEMPO = 20
# Grupos locais que dão poder sobre a máquina, pelo SID (o nome muda com o idioma do Windows).
GRUPOS_PRIVILEGIADOS = {"S-1-5-32-544": "Administrators", "S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators",
                        "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators", "S-1-5-32-578": "Hyper-V Administrators"}


class ComandoFalhou(Exception):
    pass


def _protocolo(host, porta, usuario, senha, conferir):
    return Protocol(endpoint=f"https://{host}:{porta}/wsman", transport="ntlm", username=usuario, password=senha,
                    server_cert_validation="validate" if conferir else "ignore", read_timeout_sec=TEMPO + 10, operation_timeout_sec=TEMPO)


def _rodar(protocolo, script, entrada=None):
    """Roda um script do PowerShell e devolve a saída. O script não leva segredo; o que for secreto vai em `entrada`."""
    codificado = base64.b64encode(script.encode("utf-16-le")).decode()
    shell = protocolo.open_shell(codepage=65001)
    try:
        comando = protocolo.run_command(shell, "powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", codificado])
        try:
            if entrada is not None:
                protocolo.send_command_input(shell, comando, entrada.encode(), end=True)
            saida, erro, codigo = protocolo.get_command_output(shell, comando)
        finally:
            protocolo.cleanup_command(shell, comando)
    finally:
        protocolo.close_shell(shell)
    if codigo != 0:
        raise ComandoFalhou(_mensagem(erro) or f"o comando terminou com o código {codigo}")
    return saida.decode("utf-8-sig", errors="replace")


def _mensagem(erro):
    """O PowerShell manda o erro em CLIXML; fica só o texto."""
    texto = erro.decode("utf-8", errors="replace")
    if "<Objs" in texto:
        import re
        partes = re.findall(r'<S S="Error">(.*?)</S>', texto)
        texto = "".join(partes).replace("_x000D__x000A_", " ")
    return " ".join(texto.split())[:300]


def entrar(host, porta, usuario, senha, conferir=True):
    """Confere que a senha abre a máquina. Erro se não abrir."""
    _rodar(_protocolo(host, porta, usuario, senha, conferir), "$null = $env:COMPUTERNAME")


def trocar(host, porta, usuario, atual, nova, conferir=True):
    script = f"""$ErrorActionPreference = 'Stop'
$atual = [Console]::In.ReadLine(); $nova = [Console]::In.ReadLine()
([ADSI]"WinNT://$env:COMPUTERNAME/{usuario},user").ChangePassword($atual, $nova)"""
    _rodar(_protocolo(host, porta, usuario, atual, conferir), script, f"{atual}\n{nova}\n")
    # Só vale se a nova abre a máquina.
    entrar(host, porta, usuario, nova, conferir)


def senha_recusada(erro):
    return isinstance(erro, InvalidCredentialsError)


def erro_de_rede(erro):
    return isinstance(erro, (WinRMTransportError, WinRMOperationTimeoutError, requests.exceptions.RequestException)) or (
        isinstance(erro, WinRMError) and not senha_recusada(erro))


_LISTAR = r"""$ErrorActionPreference = 'Stop'
$privilegiados = @{ %s }
$grupos = @{}
foreach ($sid in $privilegiados.Keys) {
    try { $membros = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop) } catch { continue }
    foreach ($m in $membros) {
        $nome = ($m.Name -split '\\')[-1]
        $chave = if ($m.PrincipalSource -eq 'Local') { $nome } else { $m.Name }
        if (-not $grupos.ContainsKey($chave)) { $grupos[$chave] = @{ grupos = @(); classe = [string]$m.ObjectClass; local = ($m.PrincipalSource -eq 'Local') } }
        $grupos[$chave].grupos += $privilegiados[$sid]
    }
}
$servicos = @{}
Get-CimInstance Win32_Service | Where-Object { $_.StartName -and $_.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)' } | ForEach-Object {
    $n = ($_.StartName -split '\\')[-1]; if ($n -like '*@*') { $n = ($n -split '@')[0] }
    $servicos[$n] = @($servicos[$n]) + $_.Name | Where-Object { $_ }
}
Get-ScheduledTask | Where-Object { $_.Principal.LogonType -eq 'Password' -and $_.Principal.UserId } | ForEach-Object {
    $n = ($_.Principal.UserId -split '\\')[-1]
    $servicos[$n] = @($servicos[$n]) + ("tarefa " + $_.TaskName) | Where-Object { $_ }
}
$contas = foreach ($u in Get-LocalUser) {
    [pscustomobject]@{ nome = $u.Name; local = $true; classe = 'User'; ativa = [bool]$u.Enabled; nao_expira = ($null -eq $u.PasswordExpires);
        rid500 = $u.SID.Value.EndsWith('-500'); grupos = @($grupos[$u.Name].grupos | Where-Object { $_ }); servicos = @($servicos[$u.Name] | Where-Object { $_ });
        descricao = $u.Description }
}
$fora = foreach ($k in $grupos.Keys) { if (-not $grupos[$k].local) {
    [pscustomobject]@{ nome = $k; local = $false; classe = $grupos[$k].classe; ativa = $true; nao_expira = $false; rid500 = $false;
        grupos = @($grupos[$k].grupos); servicos = @(); descricao = '' } } }
ConvertTo-Json -Compress -Depth 4 @(@($contas) + @($fora))
"""


def contas_privilegiadas(host, porta, usuario, senha, conferir=True):
    """As contas locais da máquina e as de fora (do domínio) que estão nos grupos de administração dela, cada uma com o
    motivo de ser privilegiada: grupo de administração, a conta Administrator embutida (RID 500), conta que roda
    serviço ou tarefa agendada com senha guardada na máquina."""
    mapa = "; ".join(f"'{sid}' = '{nome}'" for sid, nome in GRUPOS_PRIVILEGIADOS.items())
    saida = _rodar(_protocolo(host, porta, usuario, senha, conferir), _LISTAR % mapa).strip()
    itens = json.loads(saida) if saida else []
    if isinstance(itens, dict):
        itens = [itens]
    contas = []
    for c in itens:
        motivos = list(dict.fromkeys(c.get("grupos") or []))
        if c.get("rid500"):
            motivos.append("Administrator embutido (RID 500)")
        servicos = [s for s in (c.get("servicos") or []) if s]
        if servicos:
            motivos.append(f"roda {', '.join(servicos[:3])} com a senha guardada na máquina")
        if not c.get("ativa") and not motivos:
            continue
        classe = (c.get("classe") or "").lower()
        tipo = "grupo" if "group" in classe else "conta_de_servico" if servicos else "usuario"
        contas.append({"nome": c["nome"], "login": c["nome"], "tipo": tipo, "privilegiada": bool(motivos), "motivos": motivos,
                       "detalhes": {"local": c.get("local", True), "desativada": not c.get("ativa"), "senha_nao_expira": bool(c.get("nao_expira")),
                                    "descricao": (c.get("descricao") or "")[:200], "servicos": servicos[:5]}})
    return contas
