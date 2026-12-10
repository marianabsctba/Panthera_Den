# Nuvem de laboratório: o moto, emulador livre da AWS, com IAM e STS, em HTTPS com certificado próprio.
# Só para testar o Den: a autenticação das chaves e as políticas do IAM valem depois da montagem do cenário.
FROM python:3.12-slim
RUN pip install --no-cache-dir -q "moto[server]==5.2.7" "boto3==1.44.22"
COPY iniciar.py /iniciar.py
EXPOSE 4566
CMD ["python", "-u", "/iniciar.py"]
