"""As redes em que cada organização pode entrar pela chave do bastion (migração 021).

A chave SSH do bastion é uma só na célula: servidor que confia nela confia em todas as organizações. A plataforma libera
redes por organização, e o servidor por chave só vale se tudo o que o endereço dele resolve cair numa rede liberada.
A conferência é feita no cadastro, pela API, e de novo pelo propagador, na hora de criar o alvo no bastion.
"""

import ipaddress
import socket


def enderecos(host):
    host = (host or "").strip().strip("[]")
    try:
        return {ipaddress.ip_address(host)}
    except ValueError:
        pass
    try:
        return {ipaddress.ip_address(info[4][0].split("%")[0]) for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)}
    except (socket.gaierror, UnicodeError, ValueError):
        return set()


def liberado(host, redes):
    """True se todo endereço do host cai em alguma das redes (cidr em texto). Host que não resolve não está liberado."""
    redes = [ipaddress.ip_network(r, strict=False) for r in (redes or [])]
    ips = enderecos(host)
    return bool(ips) and all(any(ip in rede for rede in redes if rede.version == ip.version) for ip in ips)
