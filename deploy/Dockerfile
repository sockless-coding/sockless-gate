# Build from the repository root: docker build -f deploy/Dockerfile .
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build
WORKDIR /repo
COPY Directory.Build.props global.json ./
COPY src/Sockless.Gate/Sockless.Gate.csproj src/Sockless.Gate/
RUN dotnet restore src/Sockless.Gate
COPY src/ src/
# Set by the release workflow.
ARG VERSION=0.0.0-dev
RUN dotnet publish src/Sockless.Gate -c Release --no-restore -o /app -p:Version=$VERSION

FROM mcr.microsoft.com/dotnet/aspnet:11.0
WORKDIR /app
COPY --from=build /app .
# New named volumes take over this ownership, which is what lets the app run without root.
RUN install -d -o $APP_UID -g $APP_UID -m 700 /keys && install -d -o $APP_UID -g $APP_UID -m 755 /certificates
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "Sockless.Gate.dll"]
