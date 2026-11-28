FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY rules ./rules
COPY inventory/devices.yaml.example ./inventory/devices.yaml.example

# Configs and audit history live in /app/data - mount a volume to keep them.
VOLUME ["/app/data"]

ENTRYPOINT ["netguard"]
CMD ["--help"]
