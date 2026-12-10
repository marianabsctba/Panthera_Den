#!/usr/bin/env bash
# Na primeira subida, cria o domínio LAB.DEN.TEST e as contas de exemplo; depois, só sobe o controlador.
# As senhas vêm do ambiente (laboratorio.sh), e a do Administrator só serve para preparar o laboratório.
set -euo pipefail

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  samba-tool domain provision --realm=LAB.DEN.TEST --domain=LAB --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass="$AD_ADMIN_SENHA" --use-rfc2307 --option="dns forwarder = 1.1.1.1" >/dev/null
  # A senha antiga para de valer na hora da troca (o padrão do Samba ainda a aceita por 60 minutos), como num AD.
  sed -i '/^\[global\]$/a old password allowed period = 0' /etc/samba/smb.conf
  # A conta que o Den gerencia troca a própria senha: no laboratório, sem idade mínima entre trocas.
  samba-tool domain passwordsettings set --min-pwd-age=0 --max-pwd-age=0 >/dev/null
  # A conta gerenciada pelo Den: comum, troca a própria senha.
  samba-tool user create den-gerenciada "$AD_CONTA_SENHA" --given-name=Den --surname=Gerenciada >/dev/null
  # Contas para a descoberta achar: administradora do domínio, de backup com SPN (alvo de kerberoasting), comum.
  samba-tool user create adm-joana "$AD_OUTRAS_SENHA" --given-name=Joana --surname=Admin >/dev/null
  samba-tool group addmembers "Domain Admins" adm-joana >/dev/null
  samba-tool user create svc-backup "$AD_OUTRAS_SENHA" --given-name=Servico --surname=Backup >/dev/null
  samba-tool group addmembers "Backup Operators" svc-backup >/dev/null
  samba-tool spn add MSSQLSvc/sql01.lab.den.test:1433 svc-backup >/dev/null
  samba-tool user setexpiry svc-backup --noexpiry >/dev/null
  samba-tool user create joao "$AD_OUTRAS_SENHA" --given-name=Joao --surname=Comum >/dev/null
  # Um grupo dentro de outro: quem está em "Operacao TI" é administrador do domínio por tabela.
  samba-tool group add "Operacao TI" >/dev/null
  samba-tool group addmembers "Domain Admins" "Operacao TI" >/dev/null
  samba-tool user create ana.ops "$AD_OUTRAS_SENHA" --given-name=Ana --surname=Ops >/dev/null
  samba-tool group addmembers "Operacao TI" ana.ops >/dev/null
fi
exec samba --foreground --no-process-group
