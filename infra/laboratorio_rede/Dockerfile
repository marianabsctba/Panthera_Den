# Equipamento de rede de laboratório: um SIMULADOR próprio do Den, que fala por SSH o dialeto do Cisco IOS / IOS-XE
# (enable, show running-config, configure terminal, username ... secret, write memory). Não é o IOS nem vem da Cisco:
# serve para testar a troca de senha, a descoberta e a sessão gravada pelo bastion sem um equipamento de verdade.
FROM python:3.12-slim
RUN pip install --no-cache-dir -q "paramiko==3.5.1"
COPY simulador.py /simulador.py
VOLUME /dados
EXPOSE 22
CMD ["python", "-u", "/simulador.py"]
