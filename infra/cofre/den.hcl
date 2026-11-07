# Cofre de uma célula do Den. Armazenamento embutido (Raft), em um nó; para alta disponibilidade, mais nós no mesmo cluster.
storage "raft" {
  path    = "/openbao/file"
  node_id = "den-cofre-1"
}

# Só na rede interna e em 127.0.0.1 da máquina (docker-compose.yml). TLS entre componentes é pendência da célula.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

# Destrava sozinho ao subir, com a chave guardada fora do banco do cofre. Em produção, troque por KMS, PKCS#11 ou
# o transit de outro cofre: quem tem o disco inteiro desta máquina tem também esta chave.
seal "static" {
  current_key_id = "den-1"
  current_key    = "file:///openbao/chave/abertura"
}

api_addr      = "http://127.0.0.1:8210"
cluster_addr  = "http://127.0.0.1:8201"
disable_mlock = true
ui            = false
