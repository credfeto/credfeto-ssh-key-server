FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a

# distroless cc ships no ICU libraries
ENV DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true

WORKDIR /usr/src/app

# Bundle App and basic config
COPY Credfeto.Keys.Server .
COPY appsettings.json .

# Keep the uid/gid used by earlier images so the existing key store volume stays writable
USER 1654:1654

# Fail the build if the binary cannot load its native dependencies on this base image
RUN [ "/usr/src/app/Credfeto.Keys.Server", "--self-test" ]

EXPOSE 8080

ENTRYPOINT [ "/usr/src/app/Credfeto.Keys.Server" ]

# Perform a healthcheck. Note that ECS ignores this, so this is for local development
HEALTHCHECK --interval=5s --timeout=2s --retries=3 --start-period=5s CMD [ "/usr/src/app/Credfeto.Keys.Server", "--health-check", "http://127.0.0.1:8080/ping?source=docker" ]
