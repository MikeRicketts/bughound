FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter && install -d -o 10001 -g 10001 /var/lib/bughunter/frozen /run/bughunter /opt/bughunter/hunter
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 hunter/verify.py hunter/sandbox.py /opt/bughunter/hunter/
USER 10001:10001
CMD ["python3", "/opt/bughunter/hunter/verify.py"]
