-- O banco nasce fechado para todos (infra/banco/iniciar.sh). Só os papéis do Den conectam nele.
GRANT CONNECT ON DATABASE den TO den_api, den_trabalhador;
