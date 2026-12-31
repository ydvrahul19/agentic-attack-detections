FROM python:3.13-slim
ADD --checksum=sha256:66fa66f3b730b2fb086003863428b382b2898d343adb4b5dfab5598b4d739eed --chmod=755 https://github.com/open-policy-agent/opa/releases/download/v1.9.0/opa_linux_amd64_static /usr/local/bin/opa
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e ".[aws]" && useradd --create-home app && mkdir out && chown app out
USER app
ENTRYPOINT ["risk-accel"]
CMD ["run"]
