# Controlador de domínio de laboratório: Samba no papel de Active Directory (o mesmo LDAP, Kerberos e grupos do AD).
# Só para testar o Den: domínio LAB.DEN.TEST, contas de exemplo, LDAPS na 636 com certificado próprio.
FROM debian:bookworm-slim
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends samba samba-ad-provision samba-ad-dc winbind krb5-user ldb-tools \
      >/dev/null \
 && rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf
COPY iniciar.sh /iniciar.sh
EXPOSE 389 636
CMD ["bash", "/iniciar.sh"]
