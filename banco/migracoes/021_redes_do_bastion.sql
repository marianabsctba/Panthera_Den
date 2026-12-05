-- O bastion entra nos servidores SSH com uma chave só, a mesma para todas as organizações da célula (o Warpgate tem uma
-- chave por instalação). Então todo servidor que confia nessa chave confia em qualquer organização que cadastre o
-- endereço dele. Quem decide para onde cada organização pode entrar pela chave é a plataforma: as redes liberadas por
-- organização. Servidor com senha no cofre não depende disto (a senha é da organização, e só ela a tem).
CREATE TABLE redes_do_bastion (
  organizacao_id uuid NOT NULL REFERENCES organizacoes (id),
  rede cidr NOT NULL,
  liberada_por text NOT NULL,
  liberada_em timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organizacao_id, rede)
);
ALTER TABLE redes_do_bastion ENABLE ROW LEVEL SECURITY;
ALTER TABLE redes_do_bastion FORCE ROW LEVEL SECURITY;
-- A organização vê as redes dela; só a plataforma libera e tira.
CREATE POLICY ver ON redes_do_bastion FOR SELECT TO den_api USING (organizacao_id = den_organizacao_atual() OR den_plataforma());
CREATE POLICY plataforma_libera ON redes_do_bastion FOR INSERT TO den_api WITH CHECK (den_plataforma());
CREATE POLICY plataforma_tira ON redes_do_bastion FOR DELETE TO den_api USING (den_plataforma());
GRANT SELECT, INSERT, DELETE ON redes_do_bastion TO den_api;
-- O propagador confere de novo na hora de criar o alvo no bastion (o nome pode passar a resolver para outro lugar).
CREATE POLICY trabalhador ON redes_do_bastion FOR SELECT TO den_trabalhador USING (true);
GRANT SELECT ON redes_do_bastion TO den_trabalhador;

-- O que já existia continua funcionando: cada organização fica com os endereços (IP) dos servidores por chave que ela já
-- tinha cadastrado. Servidor cadastrado por nome precisa da liberação da plataforma.
INSERT INTO redes_do_bastion (organizacao_id, rede, liberada_por)
SELECT DISTINCT organizacao_id, (alvo_host || CASE WHEN alvo_host LIKE '%:%' THEN '/128' ELSE '/32' END)::cidr, 'Den: migração 021'
  FROM recursos
 WHERE alvo_autenticacao = 'chave' AND alvo_host ~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$'
ON CONFLICT DO NOTHING;
