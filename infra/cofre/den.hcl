# Cofre de uma célula do Den: três nós num cluster Raft (o armazenamento embutido). Um é o ativo; os outros recebem cada
# escrita e respondem pelo ativo. Com um nó fora, os outros dois seguem; com dois fora, o cofre para de aceitar escritas
# (é a maioria que decide, para nunca haver dois ativos). O infra/selo_do_cofre.py gera um arquivo destes por nó, com o número dele e o selo de agora.
storage "raft" {
  path    = "/openbao/file"
  node_id = "den-cofre-__NO__"

  # Nó novo (ou que perdeu o disco) entra no cluster sozinho, pelo nó que responder.
  retry_join {
    leader_api_addr = "http://cofre:8200"
  }
  retry_join {
    leader_api_addr = "http://cofre-2:8200"
  }
  retry_join {
    leader_api_addr = "http://cofre-3:8200"
  }
}

# Só na rede interna e em 127.0.0.1 da máquina (docker-compose.yml). TLS entre componentes é pendência da célula.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

# Destrava sozinho ao subir. O selo é a chave num HSM, por PKCS#11 (o padrão), ou uma chave estática num arquivo; na
# passagem de um para o outro, os dois (infra/selo_do_cofre.py).
__SELO__

api_addr      = "http://__NOME__:8200"
cluster_addr  = "http://__NOME__:8201"
disable_mlock = true
ui            = false
