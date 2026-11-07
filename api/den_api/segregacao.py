"""Segregação de funções: que direitos não podem ficar com a mesma identidade ao mesmo tempo.

Toda forma de ganhar acesso passa por aqui antes: pedido, aprovação e papel. O que já estava em conflito antes
de a regra existir aparece em /api/segregacao/violacoes, para alguém resolver.
"""

from fastapi import HTTPException


def conflitos(con, identidade_id, novos):
    """As regras que seriam quebradas se a identidade ganhasse os direitos novos, além dos que já tem."""
    novos = [str(d) for d in novos]
    if not novos:
        return []
    return con.execute(
        """WITH tera AS (
             SELECT direito_id::text AS d FROM concessoes WHERE identidade_id = %s AND revogada_em IS NULL
             UNION SELECT unnest(%s::text[]))
           SELECT r.nome, da.nome AS direito_a, db.nome AS direito_b
             FROM regras_de_segregacao r JOIN direitos da ON da.id = r.direito_a JOIN direitos db ON db.id = r.direito_b
            WHERE (r.direito_a::text = ANY(%s) OR r.direito_b::text = ANY(%s))
              AND r.direito_a::text IN (SELECT d FROM tera) AND r.direito_b::text IN (SELECT d FROM tera)""",
        (identidade_id, novos, novos, novos)).fetchall()


def barrar(con, identidade_id, novos):
    achados = conflitos(con, identidade_id, novos)
    if achados:
        c = achados[0]
        raise HTTPException(status_code=409, detail=f"Segregação de funções: {c['nome']} ({c['direito_a']} e {c['direito_b']} não ficam com a mesma pessoa).")
