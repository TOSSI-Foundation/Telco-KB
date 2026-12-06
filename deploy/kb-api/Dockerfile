# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# Knowledge API (REST and MCP). The project sources are mounted at run time (the code reads
# sources.yaml relative to its own location), so the image holds only
# the Python runtime and the pinned dependencies.
FROM python:3.10-slim
COPY requirements.lock /tmp/requirements.lock
RUN pip install --no-cache-dir --no-deps -r /tmp/requirements.lock \
 && useradd --uid 1000 --create-home kb
USER kb
WORKDIR /telco-kb
ENV PYTHONPATH=/telco-kb PYTHONUNBUFFERED=1
