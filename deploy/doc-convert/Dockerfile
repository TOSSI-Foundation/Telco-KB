# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Headless LibreOffice Writer for converting legacy .doc specs to .docx.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libreoffice-writer-nogui \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /data
ENTRYPOINT ["soffice", "-env:UserInstallation=file:///tmp/lo-profile", "--headless", "--convert-to", "docx", "--outdir"]
