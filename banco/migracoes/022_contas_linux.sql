-- As contas Linux de cada pessoa, para o EPM saber de quem é um pedido de elevação (a conta "ana" na máquina web-01 é
-- da Ana). Com isso vale o controle duplo também ali: ninguém aprova o pedido que veio de uma conta sua.
ALTER TABLE identidades ADD COLUMN contas_linux text[] NOT NULL DEFAULT '{}'
  CHECK (cardinality(contas_linux) <= 20 AND array_to_string(contas_linux, ',') ~ '^([a-z_][a-z0-9_.-]{0,31}(,|$))*$');
CREATE INDEX ON identidades USING gin (contas_linux);
