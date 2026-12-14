FROM python:3.12-alpine@sha256:bc21b0346f531d55bcf3759f1f03df668fa0f0ba6bb1f5fa50f395f9dd680ea7
# No runtime dependency installation. Remove the bundled package manager.
RUN python -m pip uninstall -y pip
WORKDIR /app
COPY workload/release.py containers/server.py ./
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python", "-B", "-S", "-u", "/app/server.py"]
