# The newest Python, because an older one cannot read code that is written for a newer one.
FROM python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ENV PYTHONDONTWRITEBYTECODE=1
RUN groupadd --gid 10001 bughunter && useradd --uid 10001 --gid bughunter --no-create-home bughunter && install -d -o 10001 -g 10001 /work && install -d /opt/bughunter/hunter /opt/bughunter/prompts
COPY --chmod=0555 docker/common/diagnostics.py /opt/bughunter/diagnostics.py
COPY --chmod=0555 docker/agent/placeholder.py /opt/bughunter/placeholder.py
# Only what a hunt needs. The verifier's and manager's code is left out.
COPY --chmod=0444 hunter/cli.py hunter/hunt.py hunter/prove.py hunter/tools.py hunter/calls.py hunter/loop.py hunter/llm.py hunter/map.py hunter/slow.py hunter/coverage.py hunter/compare.py hunter/combine.py hunter/prepare.py hunter/challenge.py hunter/confirm.py hunter/group.py hunter/listing.py hunter/routes.py \
  hunter/snapshot.py hunter/report.py hunter/config.json /opt/bughunter/hunter/
COPY --chmod=0444 prompts/bugs.md prompts/hunt.md prompts/read.md prompts/setup.md prompts/setup-python.md prompts/setup-node.md prompts/challenge.md prompts/group.md prompts/replay.md /opt/bughunter/prompts/
USER 10001:10001
CMD ["python3", "/opt/bughunter/placeholder.py"]
