r"""Fase 1: EPM no Windows, contra a instalação de verdade e a máquina Windows Server do laboratório (Hyper-V).

    powershell (administrador): infra/laboratorio_windows/criar_vm.ps1 e infra/laboratorio_windows/ligar_den.ps1
    sudo bash testes/rodar.sh testes/fase1/testar_epm_windows.py

Na VM, suporte e den-gerenciada são administradores e joao não. O teste baixa o agente pelo nome só dos agentes
(DEN_AGENTES_NOME, den.lab.test), instala com a autoridade do Den, observa, cria regras, passa para o modo aplicar
(suporte sai do grupo Administradores; den-gerenciada, que o teste do Windows usa, é exceção), joao roda pelo
den-elevar o que a regra libera, pede o que ela não libera, alguém aprova, e no fim a máquina é desligada no Den e o
agente devolve o grupo e se apaga.
"""

import base64
import subprocess
import sys
import time
from pathlib import Path

import winrm

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, api, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

LABORATORIO = "/opt/panthera-den/laboratorio.txt"
WINDOWS = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout.split()[2]
WINRM = 15986
AGENTES = "https://den.lab.test:8443"
NOME = f"epm-win-{RODADA}"
PASTA = r"C:\den-teste"
SISTEMA = r"C:\Windows\System32"
DADOS = r"C:\ProgramData\PantheraDen"
RAIZ_DO_WINRM = r"WSMan:\localhost\Service\RootSDDL"

texto = open(LABORATORIO).read()
senha_admin = texto.split("Senha do Administrator do Windows: ", 1)[1].splitlines()[0].strip()
senha_contas = texto.split("Senha das outras contas do Windows (suporte, svc-app, joao): ", 1)[1].splitlines()[0].strip()


def sessao(conta, senha):
    return winrm.Session(f"https://{WINDOWS}:{WINRM}/wsman", auth=(conta, senha), transport="ntlm", server_cert_validation="ignore")


admin_da_vm = sessao("Administrator", senha_admin)


def ps(script, quem=None):
    r = (quem or admin_da_vm).run_ps("$ProgressPreference = 'SilentlyContinue'\n" + script)
    return r.status_code, r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace")


def como_joao(*comando, motivo=None):
    partes = " ".join(comando)
    extra = f'-Motivo "{motivo}" ' if motivo else ""
    r = sessao("joao", senha_contas).run_cmd(f"den-elevar {extra}{partes}")
    return r.status_code, r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace")


def administradores_da_vm():
    return set(ps(r"Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { $_.Name.Split('\')[-1] }")[1].split())


def painel():
    return api(admin, "GET", "/api/epm").json()


def estacao():
    return next((e for e in painel()["estacoes"] if e["nome"] == NOME), None)


def evento(usuario, comando, resultado):
    return next((e for e in painel()["eventos"] if e["usuario"] == usuario and e["comando"].lower() == comando.lower() and e["resultado"] == resultado), None)


def regras_na_vm():
    return ps(rf"(Get-Content {DADOS}\privado\politica.json -Raw | ConvertFrom-Json).regras | ForEach-Object {{ $_.comando }}")[1]


def devolver_winrm():
    try:
        ps(f"Set-Item {RAIZ_DO_WINRM} -Value '{sddl_do_winrm}' -Force")
        return ps(f"(Get-Item {RAIZ_DO_WINRM}).Value")[1].strip() == sddl_do_winrm
    except Exception:
        return False


print(f"== rodada {RODADA}")
org = organizacao(f"epmwin-{RODADA}")
admin = pessoa(org, "Rita", "administrador")
aprovador = pessoa(org, "Saulo", "aprovador")
instalado = False
sddl_do_winrm = ""
try:
    print("== preparar a VM")
    codigo, saida, erro = ps("whoami")
    registrar("o laboratório Windows responde pelo WinRM", codigo == 0, erro)
    autoridade = subprocess.run(["docker", "exec", "den-borda", "cat", "/data/caddy/pki/authorities/local/root.crt"], capture_output=True, text=True).stdout
    b64 = base64.b64encode(autoridade.encode()).decode()
    # O WinRM desta VM só aceita administradores: o teste dá entrada ao grupo Remote Management Users e devolve no fim.
    sddl_do_winrm = ps(f"(Get-Item {RAIZ_DO_WINRM}).Value")[1].strip()
    codigo, saida, erro = ps(rf"""
        if ('{sddl_do_winrm}' -notmatch ';;;RM\)') {{ Set-Item {RAIZ_DO_WINRM} -Value ('{sddl_do_winrm}' -replace 'S:P', '(A;;GXGR;;;RM)S:P') -Force }}
        New-Item -ItemType Directory -Force {PASTA} | Out-Null
        [IO.File]::WriteAllBytes('{PASTA}\den-ca.crt', [Convert]::FromBase64String('{b64}'))
        $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
        if (-not (Select-String -Path $hosts -Pattern 'den.lab.test' -Quiet)) {{ Add-Content -Path $hosts -Value "`r`n192.168.250.1 den.lab.test" }}
        # joao entra pelo WinRM só para o teste rodar o den-elevar como ele.
        Add-LocalGroupMember -SID S-1-5-32-580 -Member joao -ErrorAction SilentlyContinue
        Add-LocalGroupMember -SID S-1-5-32-544 -Member suporte -ErrorAction SilentlyContinue
        'ok'""")
    registrar("a VM conhece o Den pelo nome dos agentes e tem a autoridade dele", codigo == 0 and "ok" in saida, erro)

    print("== baixar e instalar")
    # Como o agente faz: a conferência do certificado em C# (o PowerShell não roda bloco de script na linha da rede).
    codigo, saida, erro = ps(rf"""
        Add-Type -TypeDefinition @'
using System.Net; using System.Net.Security; using System.Security.Cryptography.X509Certificates;
public static class SoDoDen {{
    public static X509Certificate2 Autoridade;
    public static bool Conferir(object o, X509Certificate c, X509Chain ch, SslPolicyErrors e) {{
        if ((e & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        var cadeia = new X509Chain();
        cadeia.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        cadeia.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        cadeia.ChainPolicy.ExtraStore.Add(Autoridade);
        if (ch != null) foreach (var x in ch.ChainElements) cadeia.ChainPolicy.ExtraStore.Add(x.Certificate);
        return cadeia.Build(new X509Certificate2(c)) && cadeia.ChainElements[cadeia.ChainElements.Count - 1].Certificate.Thumbprint == Autoridade.Thumbprint;
    }}
    public static void Ligar() {{
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        ServicePointManager.ServerCertificateValidationCallback = Conferir;
    }}
}}
'@
        [SoDoDen]::Autoridade = New-Object Security.Cryptography.X509Certificates.X509Certificate2 '{PASTA}\den-ca.crt'
        [SoDoDen]::Ligar()
        Invoke-WebRequest {AGENTES}/api/v1/epm/agente.ps1 -UseBasicParsing -OutFile '{PASTA}\den-agente.ps1'
        try {{ Invoke-WebRequest {AGENTES}/api/saude -UseBasicParsing | Out-Null; 'abriu' }} catch {{ [int]$_.Exception.Response.StatusCode }}
        """)
    registrar("o agente baixa pelo nome dos agentes, com a autoridade do Den", ps(rf"Test-Path {PASTA}\den-agente.ps1")[1].strip() == "True", erro[-600:])
    registrar("pelo nome dos agentes, só o caminho do agente existe: o resto do Den dá 404", "404" in saida, saida + erro[-300:])

    def instalar(chave):
        return ps(rf"powershell -NoProfile -ExecutionPolicy Bypass -File {PASTA}\den-agente.ps1 instalar -Endereco {AGENTES} "
                  rf"-Chave {chave} -Autoridade {PASTA}\den-ca.crt -Nome {NOME}")

    codigo, saida, erro = instalar("den_inst_inventada")
    registrar("chave inventada não registra", "recusou" in saida + erro, saida + erro)
    chave = api(admin, "POST", "/api/epm/chaves", json={"nome": "laboratório Windows", "dias": 1}).json()["chave"]
    codigo, saida, erro = instalar(chave)
    instalado = "instalado" in saida
    registrar("o agente se registra e liga a tarefa como SYSTEM", instalado, saida + erro[-600:])
    registrar("a máquina aparece como Windows e conta os administradores",
              esperar(lambda: (e := estacao()) and e["em_contato"] and {"suporte", "den-gerenciada"} <= set(e["administradores"]), 60), estacao())
    registrar("a plataforma fica guardada", estacao()["plataforma"] == "windows" and "Windows" in (estacao()["sistema"] or ""), estacao())
    codigo, saida, erro = ps(rf"(Get-Acl {DADOS}\privado).Access | ForEach-Object {{ $_.IdentityReference.Value }}")
    registrar("a credencial do agente fica numa pasta só do SYSTEM e dos administradores",
              set(saida.strip().splitlines()) <= {r"NT AUTHORITY\SYSTEM", r"BUILTIN\Administrators"}, saida)

    print("== regras")
    regra = lambda **c: api(admin, "POST", "/api/epm/regras", json={"usuarios": ["joao"], "acao": "elevar", **c})  # noqa: E731
    registrar("comando do Windows sem caminho completo não entra", regra(nome="x", comando="whoami.exe").status_code == 422)
    registrar("argumento com sintaxe do Windows não entra", regra(nome="x", comando=rf"{SISTEMA}\whoami.exe a&b").status_code == 422
              and regra(nome="x", comando=rf'{SISTEMA}\whoami.exe "x"').status_code == 422)
    registrar("cmd, PowerShell e companhia não viram regra", regra(nome="x", comando=rf"{SISTEMA}\cmd.exe").status_code == 422
              and regra(nome="x", comando=rf"{SISTEMA}\WindowsPowerShell\v1.0\powershell.exe").status_code == 422
              and regra(nome="x", comando=rf"{SISTEMA}\rundll32.exe *").status_code == 422
              and regra(nome="x", comando=rf"{SISTEMA}\sc.exe query *").status_code == 422)
    r = regra(nome="mexe-no-registro", comando=rf"{SISTEMA}\reg.exe query *")
    registrar("programa que muda o sistema entra, com aviso", r.status_code == 201 and "administrador" in (r.json()["aviso"] or ""), r.text)
    api(admin, "POST", f"/api/epm/regras/{r.json()['id']}/ligar", json={"ativa": False})
    r = regra(nome="quem-sou", comando=rf"{SISTEMA}\whoami.exe")
    registrar("a regra do Windows entra", r.status_code == 201, r.text)
    regra(nome="ver-processos", comando=rf"{SISTEMA}\tasklist.exe /svc *")
    r = api(admin, "POST", "/api/epm/regras", json={"nome": "do-linux", "comando": "/usr/bin/id", "usuarios": ["*"], "acao": "elevar"})
    registrar("regra do Linux continua valendo para o Linux", r.status_code == 201)
    registrar("a política da máquina Windows leva só as regras do Windows",
              esperar(lambda: "tasklist.exe /svc *" in regras_na_vm(), 40) and "/usr/bin/id" not in regras_na_vm(), regras_na_vm())

    print("== den-elevar")
    codigo, saida, erro = como_joao(rf"{SISTEMA}\whoami.exe")
    registrar("joao roda o comando da regra como SYSTEM", codigo == 0 and r"nt authority\system" in saida.lower(), saida + erro)
    codigo, saida, erro = como_joao(rf"{SISTEMA}\whoami.exe", "/groups")
    registrar("só com os argumentos da regra: sem argumentos na regra, sem argumentos no uso", codigo != 0 and "liberado" in saida, saida + erro)
    codigo, saida, erro = como_joao(rf"{SISTEMA}\tasklist.exe", "/svc", "/fo", "csv")
    registrar("o * da regra aceita os argumentos", codigo == 0 and '"Image Name"' in saida, saida + erro)
    codigo, saida, erro = como_joao(r"c:\windows\system32\WHOAMI.EXE")
    registrar("no Windows, maiúsculas não fazem diferença", codigo == 0 and "system" in saida.lower(), saida + erro)
    # Entre aspas, o cmd de joao entrega o & ao den-elevar; o agente recusa antes de rodar qualquer coisa.
    codigo, saida, erro = como_joao(rf"{SISTEMA}\tasklist.exe", "/svc", '"a&whoami"')
    registrar("sintaxe do cmd no argumento não passa", codigo != 0 and "caractere" in saida and "Image Name" not in saida, saida + erro)
    registrar("os usos vão para o Den, com a regra que valeu", esperar(lambda: (e := evento("joao", rf"{SISTEMA}\whoami.exe", "permitido"))
                                                                         and e["origem"] == "regra" and e["por"] == "quem-sou", 40))
    registrar("a recusa também vai", esperar(lambda: evento("joao", rf"{SISTEMA}\whoami.exe /groups", "negado"), 40))
    codigo, saida, erro = ps(r"""
        $sid = (New-Object Security.Principal.NTAccount 'joao').Translate([Security.Principal.SecurityIdentifier]).Value
        $t = (New-Object -ComObject Schedule.Service); $t.Connect()
        $t.GetFolder('\PantheraDen').GetTask("elevar-$sid").GetSecurityDescriptor(4)""")
    registrar("a tarefa de joao roda como SYSTEM e só joao (e os administradores) a disparam",
              ("GRGX;;;S-1-5-21" in saida or "0x1200a9;;;S-1-5-21" in saida) and "(A;;FA;;;SY)" in saida and ";;;BU)" not in saida and ";;;WD)" not in saida, saida)
    codigo, saida, erro = ps(rf"""
        $sid = (New-Object Security.Principal.NTAccount 'suporte').Translate([Security.Principal.SecurityIdentifier]).Value
        $j = (New-Object Security.Principal.NTAccount 'joao').Translate([Security.Principal.SecurityIdentifier]).Value
        (Get-Acl "{DADOS}\pedidos\$sid").Access | Where-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $j }} | Measure-Object | Select-Object -ExpandProperty Count""")
    registrar("joao não entra na pasta de pedidos de outra conta", saida.strip() == "0", saida + erro)

    print("== aplicar")
    r = api(admin, "PUT", "/api/epm/politica", json={"modo": "aplicar", "excecoes": ["den-gerenciada"], "minutos_padrao": 15})
    registrar("a organização passa para o modo aplicar, com den-gerenciada de exceção", r.status_code == 200, r.text)
    registrar("o agente tira suporte do grupo Administradores e conta ao Den", esperar(lambda: estacao()["removidos"] == ["suporte"], 60), estacao())
    admins = administradores_da_vm()
    registrar("na VM, suporte saiu; Administrator e den-gerenciada ficaram", "suporte" not in admins and {"Administrator", "den-gerenciada"} <= admins, admins)

    print("== pedido pela máquina")
    codigo, saida, erro = como_joao(rf"{SISTEMA}\ipconfig.exe", "/all", motivo="conferir a rede da VM")
    registrar("joao pede pelo den-elevar, com o motivo", "pendente" in saida, saida + erro)
    pedido = next((p for p in painel()["pedidos"] if p["usuario"] == "joao" and p["comando"].lower() == rf"{SISTEMA}\ipconfig.exe /all".lower()), None)
    registrar("o pedido chega à console com a máquina e o motivo", pedido and pedido["estacao"] == NOME and pedido["motivo"] == "conferir a rede da VM", pedido)
    codigo, saida, erro = como_joao(rf"{SISTEMA}\cmd.exe", "/c", "whoami", motivo="preciso")
    registrar("shell como administrador não se pede: o caminho é o bastion", "bastion" in saida, saida + erro)
    codigo, saida, erro = como_joao(r"C:\Users\joao\ferramenta.exe", motivo="preciso")
    registrar("programa fora das pastas do sistema não se pede", "pasta do sistema" in saida, saida + erro)
    codigo, saida, erro = como_joao(rf"{SISTEMA}\ipconfig.exe", "/all")
    registrar("antes da aprovação, não roda", codigo != 0 and "liberado" in saida, saida + erro)
    r = api(aprovador, "POST", f"/api/epm/pedidos/{pedido['id']}/decidir", json={"aprovar": True, "minutos": 10})
    registrar("o aprovador aprova por 10 minutos", r.status_code == 200, r.text)
    registrar("aprovado, o den-elevar roda o comando", esperar(lambda: como_joao(rf"{SISTEMA}\ipconfig.exe", "/all")[0] == 0, 40))
    registrar("o uso vai para o Den ligado ao pedido", esperar(lambda: any(p["id"] == pedido["id"] and p["usos"] >= 1 for p in painel()["pedidos"]), 40))
    api(admin, "POST", f"/api/epm/pedidos/{pedido['id']}/encerrar")
    registrar("encerrada, a elevação para de valer na próxima volta", esperar(lambda: como_joao(rf"{SISTEMA}\ipconfig.exe", "/all")[0] != 0, 40))

    print("== desligar")
    e = estacao()
    registrar("desligar na console", api(admin, "POST", f"/api/epm/estacoes/{e['id']}/desligar").status_code == 200)
    registrar("o agente devolve suporte ao grupo Administradores", esperar(lambda: "suporte" in administradores_da_vm(), 60))
    registrar("e apaga a pasta, o den-elevar e as tarefas", esperar(lambda: ps(f"Test-Path {DADOS}")[1].strip() == "False", 30)
              and "False" in ps(r"Test-Path $env:SystemRoot\den-elevar.cmd")[1]
              and ps(r"$t = New-Object -ComObject Schedule.Service; $t.Connect(); try { $t.GetFolder('\PantheraDen').GetTasks(1).Count } catch { 0 }")[1].strip() == "0")
    instalado = False
finally:
    if instalado:
        # O teste parou no meio: devolve a máquina como estava.
        ps(rf"powershell -NoProfile -ExecutionPolicy Bypass -File {DADOS}\den-agente.ps1 desinstalar")
    for _ in range(5):
        try:
            ps(f"Remove-LocalGroupMember -SID S-1-5-32-580 -Member joao -ErrorAction SilentlyContinue; "
               f"Add-LocalGroupMember -SID S-1-5-32-544 -Member suporte -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force {PASTA} -ErrorAction SilentlyContinue")
            break
        except Exception:
            time.sleep(5)
    if sddl_do_winrm.startswith("O:"):
        registrar("o WinRM da VM volta como estava", esperar(devolver_winrm, 60))

fim()
