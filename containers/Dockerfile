FROM python:3.12-alpine@sha256:cacea6413405af7efdaae645a67f890109dc8a3b5f138162491a2e56e87306a8
# No runtime dependency installation. Upgrade base packages and remove pip.
RUN apk upgrade --no-cache && python -m pip uninstall -y pip
WORKDIR /app
COPY workload/release.py containers/server.py ./
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python", "-B", "-S", "-u", "/app/server.py"]
