FROM python:3.11.18-slim-trixie@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter && install -d -o 10001 -g 10001 /work && install -d /opt/bughunter/hunter /opt/bughunter/prompts
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 docker/agent/placeholder.py /opt/bughunter/placeholder.py
# Only what a hunt needs. The verifier's and manager's code is left out.
COPY --chmod=0444 hunter/cli.py hunter/hunt.py hunter/prove.py hunter/tools.py hunter/calls.py hunter/loop.py hunter/llm.py hunter/map.py hunter/slow.py hunter/coverage.py hunter/compare.py hunter/combine.py hunter/prepare.py hunter/challenge.py hunter/confirm.py hunter/group.py hunter/listing.py \
  hunter/snapshot.py hunter/report.py hunter/score.py hunter/config.json /opt/bughunter/hunter/
COPY --chmod=0444 prompts/hunt.md prompts/setup.md prompts/challenge.md prompts/group.md prompts/replay.md /opt/bughunter/prompts/
USER 10001:10001
CMD ["python3", "/opt/bughunter/placeholder.py"]
