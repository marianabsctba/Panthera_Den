"""Para onde o Den aceita mandar pedidos em nome de uma organização: SIEM, webhook, ITSM, provedor de federação.

Quem administra uma organização escolhe esses endereços. Sem esta conferência, ela apontaria para o próprio servidor do
Den (o cofre em 127.0.0.1:8210, o provedor de identidade, o bastion) ou para a rede interna, e usaria as respostas e os
erros para mapear o que não é dela (SSRF). Então: HTTPS sempre, e nenhum endereço de loopback, rede privada, link-local
(onde moram os metadados das nuvens) ou reservado, conferido pelo que o nome resolve agora. A conferência é refeita a
cada entrega, porque o nome pode passar a resolver para outro lugar depois de aceito.

Os sistemas de fora do laboratório moram nesta máquina: DEN_DESTINOS_INTERNOS lista os host:porta liberados (e só
eles, também em HTTP), separados por vírgula.
"""

import ipaddress
import os
import socket
from urllib.parse import urlsplit


_LIBERADOS = None


def liberar(valores):
    """Cada processo chama no começo, com o .env dele: os serviços não leem o ambiente do sistema."""
    global _LIBERADOS
    _LIBERADOS = {d.strip().lower() for d in valores.get("DEN_DESTINOS_INTERNOS", "").split(",") if d.strip()}


def _liberados():
    if _LIBERADOS is not None:
        return _LIBERADOS
    return {d.strip().lower() for d in os.getenv("DEN_DESTINOS_INTERNOS", "").split(",") if d.strip()}


def _interno(endereco_ip):
    ip = ipaddress.ip_address(endereco_ip)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not ip.is_global or ip.is_multicast


def conferir_host(host, porta, liberados=None):
    """Devolve o motivo da recusa, ou None se o destino serve."""
    liberados = _liberados() if liberados is None else liberados
    host = (host or "").strip().strip("[]").lower()
    if not host:
        return "Informe o endereço."
    if f"{host}:{porta}" in liberados:
        return None
    try:
        resolvidos = {info[4][0] for info in socket.getaddrinfo(host, porta, proto=socket.IPPROTO_TCP)}
    except (socket.gaierror, UnicodeError, ValueError):
        return f"O endereço {host} não resolve."
    if any(_interno(ip.split("%")[0]) for ip in resolvidos):
        return f"O endereço {host} é desta máquina ou de uma rede interna: o Den não manda dados para lá."
    return None


def conferir_url(endereco, liberados=None):
    """HTTPS para fora; HTTP só para um host:porta liberado em DEN_DESTINOS_INTERNOS."""
    liberados = _liberados() if liberados is None else liberados
    try:
        partes = urlsplit(endereco)
        porta = partes.port or (443 if partes.scheme == "https" else 80)
    except ValueError:
        return "Endereço inválido."
    if partes.username or partes.password:
        return "O endereço não pode levar usuário e senha: use o campo próprio."
    host = (partes.hostname or "").lower()
    if partes.scheme == "http" and f"{host}:{porta}" not in liberados:
        return "O endereço precisa ser HTTPS."
    if partes.scheme not in ("https", "http"):
        return "O endereço precisa ser HTTPS."
    return conferir_host(host, porta, liberados)
