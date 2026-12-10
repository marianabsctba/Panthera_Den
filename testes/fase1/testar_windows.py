"""Fase 1: conta local do Windows, contra a instalação de verdade e uma máquina Windows Server (Hyper-V).

    powershell (administrador): infra/laboratorio_windows/criar_vm.ps1
    sudo bash testes/rodar.sh testes/fase1/testar_windows.py

Confere que o servidor RDP com a porta do WinRM entra no catálogo como trocável, que o Den troca a senha da conta pela
própria conta (a nova abre a máquina, a antiga não), que a senha errada no cofre e o certificado que não confere dão
motivo claro, que a descoberta acha as contas privilegiadas da máquina (grupo de administradores, o Administrator
embutido, conta que roda serviço) e que a senha retirada com controle duplo é trocada quando volta. No fim, devolve ao
arquivo do laboratório a senha que ficou valendo.
"""

import base64
import re
import subprocess
import sys
from pathlib import Path

import httpx
import winrm
from winrm.exceptions import InvalidCredentialsError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apoio import RODADA, VALORES, api, banco, esperar, fim, organizacao, pessoa, registrar  # noqa: E402

COFRE = VALORES["DEN_COFRE_ENDERECO"] + "/v1"
RAIZ = {"X-Vault-Token": VALORES["DEN_COFRE_RAIZ"]}
LABORATORIO = "/opt/panthera-den/laboratorio.txt"
# O Windows (a máquina do WSL) repassa estas portas para a VM do Hyper-V.
WINDOWS = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout.split()[2]
WINRM, RDP = 15986, 23390


def no_cofre(org, recurso):
    return httpx.get(f"{COFRE}/den/data/{org}/{recurso}", headers=RAIZ).json()["data"]["data"]["senha"]


def abre(senha, conta="den-gerenciada"):
    sessao = winrm.Session(f"https://{WINDOWS}:{WINRM}/wsman", auth=(conta, senha), transport="ntlm", server_cert_validation="ignore")
    try:
        return sessao.run_cmd("whoami").status_code == 0
    except InvalidCredentialsError:
        return False


def ultima_troca(recurso):
    return banco.execute("SELECT motivo, estado, erro FROM rotacoes WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1", (recurso,)).fetchone()


def trocou(recurso, motivo=None):
    """A troca acabou, ou a tentativa falhou (a troca que falha fica na fila, com o erro, para tentar de novo)."""
    u = ultima_troca(recurso)
    return u is not None and (u["estado"] != "pendente" or u["erro"] is not None) and (motivo is None or u["motivo"] == motivo)


def recurso(id_):
    return banco.execute("SELECT tipo, alvo_protocolo, alvo_usuario, alvo_porta_winrm, rotaciona FROM recursos WHERE id = %s", (id_,)).fetchone()


def estado(retirada):
    return banco.execute("SELECT estado FROM retiradas WHERE id = %s", (retirada,)).fetchone()["estado"]


texto = open(LABORATORIO).read()
senha_do_laboratorio = re.search(r"Senha do Windows \(den-gerenciada\): (\S+)", texto).group(1)
senha_do_administrator = re.search(r"Senha do Administrator do Windows: (\S+)", texto).group(1)
print(f"== rodada {RODADA} (Windows em {WINDOWS})")
org = organizacao(f"win-{RODADA}")
admin = pessoa(org, "Bia", "administrador")
aprovador = pessoa(org, "Edu", "aprovador")
membro = pessoa(org, "Ivo", "membro")
auditor = pessoa(org, "Nina", "auditor")

DADOS = {"tipo": "servidor", "alvo_host": WINDOWS, "alvo_porta": RDP, "alvo_protocolo": "rdp", "alvo_autenticacao": "senha",
         "alvo_conferir_certificado": False, "alvo_porta_winrm": WINRM, "rotacao_dias": 30}
conta = None
try:
    print("== cadastro")
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_protocolo": "ssh", "nome": f"x-{RODADA}", "alvo_usuario": "den-gerenciada"})
    registrar("porta do WinRM só em servidor Windows (RDP)", r.status_code == 422, r.text)
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "alvo_porta_winrm": None, "nome": f"sem-winrm-{RODADA}", "alvo_usuario": "den-gerenciada"})
    sem = r.json()["id"]
    registrar("sem a porta do WinRM, o RDP segue com troca manual", r.status_code == 201 and not recurso(sem)["rotaciona"], recurso(sem))
    api(admin, "PUT", f"/api/recursos/{sem}/credencial", json={"senha": senha_do_laboratorio})
    r = api(admin, "POST", f"/api/recursos/{sem}/trocar-senha")
    registrar("e o Den recusa trocar, apontando a porta do WinRM", r.status_code == 422 and "WinRM" in r.text, r.text)
    api(admin, "DELETE", f"/api/recursos/{sem}/credencial")
    r = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"den-gerenciada-{RODADA}", "alvo_usuario": "den-gerenciada"})
    registrar("o Windows com WinRM entra no catálogo", r.status_code == 201, r.text)
    conta = r.json()["id"]
    item = recurso(conta)
    registrar("como servidor RDP trocável, com a porta do WinRM", item["alvo_protocolo"] == "rdp" and item["alvo_porta_winrm"] == WINRM
              and item["rotaciona"], item)
    api(admin, "PUT", f"/api/recursos/{conta}/credencial", json={"senha": senha_do_laboratorio})
    registrar("a senha do laboratório abre a máquina", abre(senha_do_laboratorio))

    print("== troca pela própria conta")
    r = api(membro, "POST", f"/api/recursos/{conta}/trocar-senha")
    registrar("membro não manda trocar", r.status_code == 403, r.status_code)
    r = api(admin, "POST", f"/api/recursos/{conta}/trocar-senha")
    registrar("a administração manda trocar agora", r.status_code == 202, r.text)
    registrar("o Den troca a senha no Windows", esperar(lambda: trocou(conta, "manual"), 90) and ultima_troca(conta)["estado"] == "feita",
              ultima_troca(conta))
    nova = no_cofre(org, conta)
    registrar("a senha nova está no cofre e é forte", nova != senha_do_laboratorio and len(nova) >= 32)
    registrar("a nova abre a máquina", abre(nova))
    registrar("a antiga não abre mais", not abre(senha_do_laboratorio))
    registrar("nenhuma das duas aparece na auditoria", banco.execute(
        "SELECT count(*) AS n FROM auditoria WHERE dados::text LIKE %s OR dados::text LIKE %s",
        (f"%{nova}%", f"%{senha_do_laboratorio}%")).fetchone()["n"] == 0)

    print("== motivos claros")
    errada = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"errada-{RODADA}", "alvo_usuario": "den-gerenciada", "rotacao_dias": None}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{errada}/credencial", json={"senha": "Nao!E#Esta1"})
    api(admin, "POST", f"/api/recursos/{errada}/trocar-senha")
    registrar("senha errada no cofre: a troca falha com o motivo claro",
              esperar(lambda: trocou(errada), 90) and ultima_troca(errada)["estado"] != "feita" and "não abre" in (ultima_troca(errada)["erro"] or ""),
              ultima_troca(errada))
    registrar("e a conta de verdade segue com a senha do cofre", abre(no_cofre(org, conta)))
    conferindo = api(admin, "POST", "/api/recursos", json={**DADOS, "nome": f"conferindo-{RODADA}", "alvo_usuario": "den-gerenciada",
                                                            "alvo_conferir_certificado": True, "rotacao_dias": None}).json()["id"]
    api(admin, "PUT", f"/api/recursos/{conferindo}/credencial", json={"senha": no_cofre(org, conta)})
    api(admin, "POST", f"/api/recursos/{conferindo}/trocar-senha")
    registrar("conferindo o certificado, a máquina de certificado próprio é recusada antes de a senha sair",
              esperar(lambda: trocou(conferindo), 90) and ultima_troca(conferindo)["estado"] != "feita"
              and "falar com o servidor" in (ultima_troca(conferindo)["erro"] or ""), ultima_troca(conferindo))
    registrar("e a senha da conta não mudou por isso", abre(no_cofre(org, conta)))
    for x in (errada, conferindo):
        banco.execute("UPDATE rotacoes SET estado = 'falhou' WHERE recurso_id = %s AND estado = 'pendente'", (x,))
        api(admin, "DELETE", f"/api/recursos/{x}/credencial")

    print("== descoberta na máquina")
    r = api(admin, "POST", f"/api/recursos/{conta}/descobrir")
    registrar("a administração pede a varredura da máquina", r.status_code in (202, 409), r.text)

    def varredura():
        return banco.execute("SELECT estado, encontradas, erro FROM varreduras WHERE recurso_id = %s ORDER BY pedida_em DESC LIMIT 1",
                             (conta,)).fetchone()
    registrar("varredura feita, com contas", esperar(lambda: (v := varredura()) and v["estado"] != "pendente", 120) and varredura()["estado"] == "feita"
              and varredura()["encontradas"] >= 4, varredura())
    contas = {c["nome"]: c for c in api(auditor, "GET", "/api/descobertas").json()["contas"] if c["destino"].startswith(f"rdp://{WINDOWS}:{RDP}")}

    def achada(nome):
        return contas.get(nome) or {}
    registrar("conta no grupo Administrators aparece privilegiada e fora do cofre", achada("suporte").get("privilegiada")
              and "Administrators" in achada("suporte")["motivos"] and achada("suporte")["situacao"] == "nova", achada("suporte"))
    registrar("o Administrator embutido aparece pelo RID 500", achada("Administrator").get("privilegiada")
              and any("RID 500" in m for m in achada("Administrator")["motivos"]), achada("Administrator"))
    registrar("a conta que roda serviço aparece como conta de serviço, com o serviço e o Backup Operators",
              achada("svc-app").get("tipo") == "conta_de_servico" and "Backup Operators" in achada("svc-app")["motivos"]
              and any("DenApp" in m for m in achada("svc-app")["motivos"]), achada("svc-app"))
    registrar("conta comum aparece sem privilégio", achada("joao") and not achada("joao")["privilegiada"], achada("joao"))
    registrar("a conta do Den aparece como no cofre", achada("den-gerenciada").get("situacao") == "gerenciada", achada("den-gerenciada"))
    r = api(admin, "POST", f"/api/descobertas/{achada('suporte')['id']}/gerenciar", json={"nome": f"suporte-{RODADA}"})
    registrar("a conta achada vira servidor Windows no catálogo", r.status_code == 201, r.text)
    if r.status_code == 201:
        novo = recurso(r.json()["recurso_id"])
        registrar("na mesma máquina, com o WinRM e a troca ligada", novo["alvo_usuario"] == "suporte" and novo["alvo_porta_winrm"] == WINRM
                  and novo["rotaciona"], novo)

    print("== retirada da senha")
    direito = api(admin, "POST", f"/api/recursos/{conta}/direitos", json={"nome": "administração local", "privilegiado": True, "exige_aprovacao": True,
                                                                          "horas_maximas": 4}).json()["id"]
    pedido = api(membro, "POST", "/api/pedidos", json={"direito_id": direito, "motivo": "instalar atualização", "horas": 2}).json()["id"]
    api(aprovador, "POST", f"/api/pedidos/{pedido}/decidir", json={"aprovar": True, "motivo": "ok"})
    retirada = api(membro, "POST", "/api/retiradas", json={"recurso_id": conta, "motivo": "console local, chamado 9120", "minutos": 30}).json()["id"]
    r = api(aprovador, "POST", f"/api/retiradas/{retirada}/decidir", json={"aprovar": True})
    registrar("outra pessoa aprova a retirada", r.status_code == 200 and estado(retirada) == "em_uso", r.text)
    vista = api(membro, "POST", f"/api/retiradas/{retirada}/revelar").json().get("senha")
    registrar("a senha retirada é a que abre a máquina", vista and abre(vista))
    r = api(membro, "POST", f"/api/retiradas/{retirada}/devolver")
    registrar("devolvida, a troca entra na fila", r.status_code == 200 and r.json()["troca_na_fila"], r.text)
    registrar("o Den troca a senha que foi vista", esperar(lambda: trocou(conta, "retirada"), 90) and ultima_troca(conta)["estado"] == "feita",
              ultima_troca(conta))
    registrar("a senha vista não abre mais a máquina, a nova abre", not abre(vista) and abre(no_cofre(org, conta)))

    print("== rastros no Windows")
    # O PowerShell registra sozinho os scripts que acha suspeitos (evento 4104), e a auditoria de processo pode guardar a
    # linha de comando (4688): a senha não pode estar em nenhum dos dois, porque vai pela entrada padrão.
    administrador = winrm.Session(f"https://{WINDOWS}:{WINRM}/wsman", auth=("Administrator", senha_do_administrator), transport="ntlm",
                                  server_cert_validation="ignore")
    procurar = """$senhas = @([Console]::In.ReadLine(), [Console]::In.ReadLine())
$eventos = @(Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell' -MaxEvents 3000 -ErrorAction SilentlyContinue)
$eventos += @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688} -MaxEvents 3000 -ErrorAction SilentlyContinue)
$achou = @($eventos | Where-Object { $m = $_.Message; ($senhas | Where-Object { $m -and $m.Contains($_) }).Count -gt 0 }).Count
"eventos=$($eventos.Count) achou=$achou"
"""
    protocolo = administrador.protocol
    shell = protocolo.open_shell()
    comando = protocolo.run_command(shell, "powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand",
                                                              base64.b64encode(procurar.encode("utf-16-le")).decode()])
    protocolo.send_command_input(shell, comando, f"{vista}\n{no_cofre(org, conta)}\n".encode(), end=True)
    saida = protocolo.get_command_output(shell, comando)[0].decode(errors="replace")
    protocolo.cleanup_command(shell, comando)
    protocolo.close_shell(shell)
    registrar("as senhas não aparecem nos logs do PowerShell nem na criação de processos do Windows",
              (m := re.search(r"eventos=(\d+) achou=(\d+)", saida)) is not None and int(m.group(1)) > 0 and m.group(2) == "0", saida.strip())

    print("== auditoria")
    registrar("a cadeia continua inteira", api(admin, "GET", "/api/auditoria/conferir").json()["inteira"])
finally:
    # A conta sai da rotação e a fila se esvazia antes de ler a senha: uma troca atrasada não pode mudar a senha do
    # laboratório depois que ela foi devolvida ao arquivo.
    banco.execute("UPDATE recursos SET rotacao_dias = NULL, rotacionar_apos_uso = false WHERE organizacao_id = %s", (org,))
    banco.execute("UPDATE retiradas SET estado = 'encerrada', fechada_em = now() WHERE organizacao_id = %s AND estado = 'em_uso'", (org,))
    banco.execute("UPDATE rotacoes SET estado = 'falhou', erro = 'teste encerrado' WHERE organizacao_id = %s AND estado = 'pendente'", (org,))
    if conta:
        vale = no_cofre(org, conta)
        if vale != senha_do_laboratorio and abre(vale):
            open(LABORATORIO, "w").write(texto.replace(senha_do_laboratorio, vale))

fim()
