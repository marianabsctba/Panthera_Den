"""O que cada perfil pode fazer. Quem decide é a API, em cada rota; a tela só esconde o que não pode."""

VER_CATALOGO = "ver_catalogo"
GERIR_IDENTIDADES = "gerir_identidades"
GERIR_CATALOGO = "gerir_catalogo"
PEDIR_ACESSO = "pedir_acesso"
PEDIR_PARA_OUTROS = "pedir_para_outros"
DECIDIR_PEDIDOS = "decidir_pedidos"
REVOGAR_ACESSOS = "revogar_acessos"
VER_AUDITORIA = "ver_auditoria"
VER_SESSOES = "ver_sessoes"
GERIR_CHAVES = "gerir_chaves"
GERIR_GOVERNANCA = "gerir_governanca"
VER_GOVERNANCA = "ver_governanca"

PERFIS = {
    "administrador": {VER_CATALOGO, GERIR_IDENTIDADES, GERIR_CATALOGO, PEDIR_ACESSO, PEDIR_PARA_OUTROS, DECIDIR_PEDIDOS,
                      REVOGAR_ACESSOS, VER_AUDITORIA, VER_SESSOES, GERIR_CHAVES, GERIR_GOVERNANCA, VER_GOVERNANCA},
    "aprovador": {VER_CATALOGO, PEDIR_ACESSO, DECIDIR_PEDIDOS},
    # Quem audita vê tudo e não muda nada, nem pede acesso: assim o que ele confere não passa por ele.
    "auditor": {VER_CATALOGO, VER_AUDITORIA, VER_SESSOES, VER_GOVERNANCA},
    "membro": {VER_CATALOGO, PEDIR_ACESSO},
}


def pode(perfil, permissao):
    return permissao in PERFIS.get(perfil, set())


def do_perfil(perfil):
    return sorted(PERFIS.get(perfil, set()))
