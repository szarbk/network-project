FROM python:3.11-slim
WORKDIR /app
COPY protocol.py storage.py dns_client.py server.py .
RUN mkdir -p /app/data /app/tmp
CMD ["python", "-u", "server.py"]
