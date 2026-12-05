# O cofre do Den: o OpenBao com o plugin de PKCS#11 (o jeito de falar com um HSM desde o OpenBao 2.7) e o SoftHSM, o
# HSM em software do laboratório. Com um HSM de verdade, a biblioteca do fabricante entra montada no contêiner
# (DEN_HSM_LIB) e o SoftHSM fica sem uso.
#
# O plugin vem do repositório oficial do OpenBao, numa versão fixa, e só entra se o SHA-256 bater com o publicado.
ARG OPENBAO_VERSAO
FROM alpine:3.22 AS plugin
ARG PLUGIN_VERSAO=0.3.0
ARG PLUGIN_SHA256=c112c670e1bcca7a7b7625b13c0ecf1a43a62cd2651d29bf23befb2ad47c49bf
RUN apk add --no-cache curl \
 && curl -fsSLo /plugin.tgz "https://github.com/openbao/openbao-plugins/releases/download/kms-pkcs11-v${PLUGIN_VERSAO}/openbao-plugin-kms-pkcs11_linux_amd64_v1.tar.gz" \
 && echo "${PLUGIN_SHA256}  /plugin.tgz" | sha256sum -c - \
 && mkdir /plugin && tar -xzf /plugin.tgz -C /plugin

FROM openbao/openbao:${OPENBAO_VERSAO}
USER root
# O plugin é feito para glibc; a imagem é Alpine (musl): o gcompat faz a ponte, como a documentação do OpenBao indica.
RUN apk add --no-cache gcompat softhsm opensc \
 && mkdir -p /openbao/plugins /var/lib/softhsm/tokens \
 && chown -R openbao:openbao /var/lib/softhsm
COPY --from=plugin /plugin/openbao-plugin-kms-pkcs11_linux_amd64_v1 /openbao/plugins/openbao-plugin-kms-pkcs11
RUN chmod 755 /openbao/plugins/openbao-plugin-kms-pkcs11
