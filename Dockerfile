ARG url_docker=docker.io
ARG url_pypi=https://pypi.org/simple/
FROM ${url_docker}/jupyterhub/jupyterhub:6.3.0

ARG url_pypi
ENV url_pypi=${url_pypi}

WORKDIR /srv/jupyterhub

COPY requirements.txt /srv/jupyterhub/requirements.txt
RUN pip install --no-cache-dir -r /srv/jupyterhub/requirements.txt --index-url ${url_pypi}

COPY env_authenticator.py /srv/jupyterhub/env_authenticator.py
COPY jupyterhub_config.py /srv/jupyterhub/jupyterhub_config.py
COPY templates /srv/jupyterhub/templates

CMD ["jupyterhub", "-f", "/srv/jupyterhub/jupyterhub_config.py"]