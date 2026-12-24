FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter
COPY --chmod=0555 docker/cases/command/vulnerable/server.py /opt/bughunter/server.py
COPY --chmod=0555 docker/cases/command/seed.py docker/cases/command/healthcheck.py docker/cases/command/check.py /opt/bughunter/
USER 10001:10001
HEALTHCHECK --interval=0.2s --timeout=1s --retries=20 --start-period=0.1s CMD ["python3", "/opt/bughunter/healthcheck.py"]
CMD ["python3", "/opt/bughunter/server.py"]
