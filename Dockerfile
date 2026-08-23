FROM eclipse-temurin:17-jdk-jammy

ARG APKTOOL_VERSION=2.9.3
ARG BUILD_TOOLS_VERSION=34.0.0
ARG CMDLINE_TOOLS=11076708   # Android commandline-tools build

ENV DEBIAN_FRONTEND=noninteractive \
    ANDROID_SDK_ROOT=/opt/android-sdk \
    GADGET_CACHE=/work/.gadget-cache

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl xz-utils zip unzip python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fSL -o /usr/local/bin/apktool \
        https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool \
    && curl -fSL -o /usr/local/bin/apktool.jar \
        https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar \
    && chmod +x /usr/local/bin/apktool /usr/local/bin/apktool.jar

RUN mkdir -p ${ANDROID_SDK_ROOT}/cmdline-tools \
    && curl -fSL -o /tmp/cmdtools.zip \
        https://dl.google.com/android/repository/commandlinetools-linux-${CMDLINE_TOOLS}_latest.zip \
    && unzip -q /tmp/cmdtools.zip -d ${ANDROID_SDK_ROOT}/cmdline-tools \
    && mv ${ANDROID_SDK_ROOT}/cmdline-tools/cmdline-tools ${ANDROID_SDK_ROOT}/cmdline-tools/latest \
    && yes | ${ANDROID_SDK_ROOT}/cmdline-tools/latest/bin/sdkmanager --licenses >/dev/null \
    && ${ANDROID_SDK_ROOT}/cmdline-tools/latest/bin/sdkmanager "build-tools;${BUILD_TOOLS_VERSION}" >/dev/null \
    && rm -f /tmp/cmdtools.zip

ENV PATH="${ANDROID_SDK_ROOT}/build-tools/${BUILD_TOOLS_VERSION}:${PATH}"

COPY patch-gadget.sh inject_loader.py inject_internet.py /opt/patcher/
RUN chmod +x /opt/patcher/patch-gadget.sh

WORKDIR /work
ENTRYPOINT ["/opt/patcher/patch-gadget.sh"]
CMD ["--help"]
