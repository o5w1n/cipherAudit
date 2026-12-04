FROM python:3.13.16-slim

WORKDIR /app
ARG LOCK=requirements.lock
COPY ${LOCK} requirements.lock
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY src/ src/
COPY lab/pki/gen_certs.py lab/pki/gen_certs.py

ENV PYTHONPATH=/app/src
ENTRYPOINT ["python", "-m", "cipheraudit"]
