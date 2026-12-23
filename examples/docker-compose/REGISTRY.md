# Container registry for the danu images

This guide sets up `registry.danu.li`, the registry the danu CI pushes its images to. It is
written so that it can be followed step by step on the server, also by an agent such as Claude
Code: every step says what to check before and after.

## Target

| What | Value |
|---|---|
| Domain | `registry.danu.li`, an A/CNAME record to the danu server (144.76.4.59) |
| Images | `registry.danu.li/danu`, `registry.danu.li/danu-signal`, `registry.danu.li/web` |
| Pull (GET/HEAD) | anonymous, no login |
| Push, delete | basic auth with one user |
| CI secrets | `REGISTRY_USER`, `REGISTRY_PASSWORD` (GitHub) |
| TLS | Let's Encrypt through the Traefik already running on the server |
| Storage | a volume holding `/var/lib/registry` (back it up like the other data) |

The registry image (`registry:2` / `registry:3`) can't mix anonymous pulls with authenticated
pushes, so it runs **without** its own auth and Traefik does it with two routers:

- `registry-write`: `Path(/v2/)` or `Method` `POST`, `PUT`, `PATCH`, `DELETE`, priority 100, with
  a `basicauth` middleware;
- `registry-read`: everything else on the domain, priority 10, no middleware.

The `/v2/` ping must be in the write router: the docker client only sends its credentials after
the ping answered with a `401` challenge. Without it, `docker push` fails with "no basic auth
credentials" even after `docker login`. Anonymous pulls still work, as docker then sends its
requests without credentials. `/v2/_catalog` (the list of images) is readable by anybody.

The registry container publishes no port: only Traefik may reach it, or the auth is bypassed.

## 0. Find out how the server runs its containers

```bash
docker info --format '{{.Swarm.LocalNodeState}}'   # "active": swarm, probably Coop Cloud
docker service ls 2>/dev/null | grep -i traefik      # Coop Cloud / swarm traefik
docker ps --format '{{.Names}} {{.Image}}' | grep -i traefik   # docker-compose traefik
docker network ls | grep -E 'proxy|traefik'
which abra && abra app ls                            # Coop Cloud tooling
dig +short registry.danu.li                          # must give the server's IP
```

- Swarm with a `proxy` overlay network and `abra`: follow **A. Coop Cloud**.
- A `traefik` container from docker-compose (network `traefik_traefik`, as in
  `docker-compose.signalling.yaml`): follow **B. docker-compose**.
- Don't install a second Traefik next to an existing one: both would want ports 80 and 443.

Note which Traefik version runs (`docker inspect <traefik> --format '{{.Config.Image}}'`). The
rules below use `Method()` with one argument each, which works in Traefik v2 and v3.

## 1. Create the user (both variants)

```bash
docker run --rm --entrypoint htpasswd httpd:2 -Bbn <user> <password> | head -1
```

This prints `<user>:$2y$05$…`. In a compose file every `$` must be written as `$$`:

```bash
docker run --rm --entrypoint htpasswd httpd:2 -Bbn <user> <password> | head -1 | sed -e 's/\$/$$/g'
```

Keep `<user>` / `<password>` for `docker login` and the CI secrets. Never commit the hash.

## A. Coop Cloud (abra)

The catalogue has no recipe for this setup:

- `container-registry` (image `registry:3.0.0`) is configured as a pull-through **cache of
  Docker Hub** (`REGISTRY_PROXY_REMOTEURL`). A cache refuses pushes, and the recipe has no auth.
- `distribution` is a work-in-progress from 2021 with hard-coded domains.

So use `container-registry` and change its compose file locally.

1. Get the recipe and create the app:

   ```bash
   abra recipe fetch container-registry        # into ~/.abra/recipes/container-registry
   abra app new container-registry -s <server> -D registry.danu.li
   abra app config registry.danu.li            # check DOMAIN and LETS_ENCRYPT_ENV=production
   ```

2. Edit `~/.abra/recipes/container-registry/compose.yml`, in the `app` service:
   - remove `REGISTRY_PROXY_REMOTEURL` from `environment`, and add
     `REGISTRY_STORAGE_DELETE_ENABLED: "true"`;
   - replace the router labels under `deploy.labels` by the two routers. Keep the names of the
     entrypoint, cert resolver and network the recipe already uses (`web-secure`,
     `${LETS_ENCRYPT_ENV}`, `proxy`), and keep the recipe's other labels (e.g.
     `coop-cloud.${STACK_NAME}.version`):

   ```yaml
       deploy:
         labels:
           - "traefik.enable=true"
           - "traefik.http.services.${STACK_NAME}.loadbalancer.server.port=5000"
           - "traefik.http.middlewares.${STACK_NAME}-auth.basicauth.users=<output of step 1 with $$>"
           - "traefik.http.middlewares.${STACK_NAME}-auth.basicauth.realm=danu registry"
           - "traefik.http.routers.${STACK_NAME}-write.rule=Host(`${DOMAIN}`) && (Path(`/v2/`) || Method(`POST`) || Method(`PUT`) || Method(`PATCH`) || Method(`DELETE`))"
           - "traefik.http.routers.${STACK_NAME}-write.priority=100"
           - "traefik.http.routers.${STACK_NAME}-write.middlewares=${STACK_NAME}-auth"
           - "traefik.http.routers.${STACK_NAME}-write.entrypoints=web-secure"
           - "traefik.http.routers.${STACK_NAME}-write.tls.certresolver=${LETS_ENCRYPT_ENV}"
           - "traefik.http.routers.${STACK_NAME}-write.service=${STACK_NAME}"
           - "traefik.http.routers.${STACK_NAME}-read.rule=Host(`${DOMAIN}`)"
           - "traefik.http.routers.${STACK_NAME}-read.priority=10"
           - "traefik.http.routers.${STACK_NAME}-read.entrypoints=web-secure"
           - "traefik.http.routers.${STACK_NAME}-read.tls.certresolver=${LETS_ENCRYPT_ENV}"
           - "traefik.http.routers.${STACK_NAME}-read.service=${STACK_NAME}"
   ```

   Compare with the recipe's original labels first (`git -C ~/.abra/recipes/container-registry
   diff`): if it names its service or entrypoint differently, use its names. The hash in a label
   is visible in `docker service inspect`; that is acceptable for a bcrypt hash, but a Docker
   secret with Traefik's `usersfile` is the stricter alternative.

3. Deploy the changed recipe (`--chaos` deploys the uncommitted local version):

   ```bash
   abra app deploy registry.danu.li --chaos
   abra app ps registry.danu.li
   abra app logs registry.danu.li
   ```

`abra recipe upgrade` or a new `abra recipe fetch` overwrite the local change: keep the diff
(e.g. commit it on a local branch of the recipe) and re-apply it after upgrades.

## B. docker-compose

`docker-compose.registry.yaml` in this directory is the complete setup for the Traefik of
`docker-compose.signalling.yaml` (network `traefik_traefik`, entrypoint `websecure`, cert
resolver `myresolver`).

1. Copy it to its own directory on the server, e.g. `~/registry/docker-compose.yaml`.
2. Replace `registry.example.com` (both rules) by `registry.danu.li`, and the placeholder of
   `basicauth.users` by the output of step 1 (with `$$`).
3. If the server's Traefik uses other names for the network, entrypoint or cert resolver
   (`docker inspect <traefik>` shows its command line), use those.
4. Start it and check the config is valid:

   ```bash
   docker compose config -q && docker compose up -d
   docker compose logs -f registry
   ```

The images are stored in `./data/registry` next to the compose file.

## 2. Check it (both variants)

Wait until Traefik picked up the routers and has a certificate (a few seconds to a minute):

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://registry.danu.li/v2/                 # 401
curl -s -o /dev/null -w '%{http_code}\n' -u <user>:<password> https://registry.danu.li/v2/  # 200
curl -s https://registry.danu.li/v2/_catalog                                          # {"repositories":[...]}
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://registry.danu.li/v2/x/blobs/uploads/  # 401
```

Then with the docker client:

```bash
docker pull busybox && docker tag busybox registry.danu.li/smoke:1
docker push registry.danu.li/smoke:1            # fails: no basic auth credentials
docker login registry.danu.li -u <user>         # Login Succeeded
docker push registry.danu.li/smoke:1            # works
docker logout registry.danu.li
docker rmi registry.danu.li/smoke:1
docker pull registry.danu.li/smoke:1            # works without login
```

A `404` instead of `401` on `/v2/` means Traefik doesn't route the domain yet (check the labels,
the network and `docker logs <traefik>`). To remove the test image, delete its manifest with
credentials and run the garbage collector:

```bash
D=$(curl -sI -u <user>:<password> -H 'Accept: application/vnd.oci.image.index.v1+json' \
  https://registry.danu.li/v2/smoke/manifests/1 | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}' | tr -d '\r')
curl -s -u <user>:<password> -X DELETE https://registry.danu.li/v2/smoke/manifests/$D
docker exec <registry container> registry garbage-collect /etc/docker/registry/config.yml
```

The config path is `/etc/docker/registry/config.yml` in `registry:2` and
`/etc/distribution/config.yml` in `registry:3` (Coop Cloud's recipe).

## 3. Connect the CI and the danu services

1. Add `REGISTRY_USER` and `REGISTRY_PASSWORD` as secrets on GitHub (repository settings →
   Secrets and variables → Actions). The workflows in `.github/workflows/` log in to
   `registry.danu.li` with them:
   - "Docker Build Dev" runs on every push to `main` and publishes `:dev`;
   - "Docker Build" runs on a release tag and publishes `:latest` and `:<tag>`.
2. Fill the registry: run one of the two workflows, or push from a machine with
   `docker login registry.danu.li` (`make` targets in the repository root build the images).
3. Only then point the server's danu compose file to `registry.danu.li/danu-signal:latest`,
   `registry.danu.li/danu:latest` and `registry.danu.li/web:latest`, and run
   `docker compose pull && docker compose up -d`. Pulling needs no login.
4. Let the server update itself: install [danu-update.service](danu-update.service) and
   [danu-update.timer](danu-update.timer) (see the comments at their top). Every 10 minutes
   they pull the images and recreate only the containers whose image changed. The CI needs no
   access to the server.

Before the first start of danu images over an existing fledger installation, back up its
configuration volumes: the danu node renames the old `fledger_*` files on start.

If a proxy in front of the registry runs CrowdSec, whitelist the registry's `401` and `404`
answers: a push gets a `401` on every blob upload and a `404` for every blob the registry
doesn't have yet, which the brute-force and probing scenarios ban. As a parser in
`/etc/crowdsec/parsers/s02-enrich/`:

```yaml
name: local/registry-danu-whitelist
description: "docker push gets a 401 on every blob upload and a 404 for every blob and manifest the registry lacks"
whitelist:
  reason: "registry.danu.li auth challenge and existence checks"
  expression:
    - evt.Meta.target_fqdn == 'registry.danu.li' && evt.Meta.http_status in ['401', '404'] && evt.Meta.http_path startsWith '/v2/'
```
