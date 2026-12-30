---
title: Bring your own tool
type: how-to
summary: Add any public Docker image as a tool in your workflows without writing code or forking the app.
---

## Before you start

- Sign in as an **admin** on a local or self-hosted install of Ars0n Framework v2.
- Confirm custom tools are enabled (`ARS0N_CUSTOM_TOOLS=1`, which is on by default in `docker-compose.yml`). When `ARS0N_CUSTOM_TOOLS` is unset, all custom tool routes answer `404` and the UI hides the feature completely.
- Choose a public Docker image hosted on **Docker Hub** (`docker.io`), **GitHub Container Registry** (`ghcr.io`), or **Quay** (`quay.io`). Private registries and tools that require root or raw network sockets are not supported.

## Steps

### 1. Open Add your own tool

1. Click **Library** in the top bar.
2. Click **Add your own tool** (or click **Open a file** to load an existing `.tool.yaml` file into the form without pulling or saving anything yet).

### 2. Lock the image to an exact version

1. Enter a public image name, for example `docker.io/projectdiscovery/tlsx:v1.5.0`.
2. Click **Look it up**. The Docker gatekeeper pulls the image once and pins it to its immutable `sha256` digest. You can leave the page while the pull finishes.
3. Review the name, short description (`about`), optional `program` override, and timeout (`minutes`, 1 to 360).

### 3. Choose what goes in and what comes out

1. Pick **Takes** (which target list feeds the tool) and **Gives** (where parsed results go):
   - **Company:** `target`, `network_ranges`, `root_domains`, `live_web_servers` -> `network_ranges`, `root_domains`, or `findings`.
   - **Wildcard:** `target`, `root_domains`, `subdomains`, `live_web_servers` -> `subdomains`, `live_web_servers`, or `findings`.
   - **URL:** `target`, `live_web_servers`, `endpoints` -> `endpoints` or `findings`.
2. Choose how inputs are passed in: **Whole list as one file** (`{targets}`) or **One run per target** (`{target}`, up to 500 targets, 4 at a time).
3. Choose how to read stdout: **Each line is one result** (`lines`), **A field in JSON** (`json`), or **Text that matches a pattern** (`pattern`, Go RE2).

### 4. Write the command and settings

1. Enter the command arguments. Wrap any configurable option in `{curly_braces}` (for example `-l {targets} -san -cn -ro -silent -c {connections} -p {port}`). Every new `{word}` adds a settings row automatically.
2. Supported built-in words: `{targets}` (path `/ars0n/targets.txt`), `{target}` (one target in `each` mode), `{header}` (the target's custom HTTP header), and `{rate}` (the target's requests-per-second limit). Wrap optional header or rate flags in square brackets, such as `[-H {header}]` or `[-rl {rate}]`, so they disappear cleanly when a target does not set them.
3. Use the right-hand preview (**What people see** and **As a file**) to check how the settings form, command line, and portable YAML look.

### 5. Try it and save

1. Click **Run on 3 ...** under **4. Try it**. The tool runs through the exact same locked-down container and scope filter as a real run, on up to 3 in-scope values from the selected target, showing **What it printed** and **What the app understood** side by side. Nothing is written to the database.
2. Click **Add to my library**.

### 6. Put the tool into a workflow

1. Open **Workflows** and edit any custom workflow matching the tool's target type.
2. Click **Your own step** to create a custom step (or copy a template from your **Library**), or select any existing built-in step and pick the tool under **Add your own tool**.
3. Configure per-step setting values in the inspector (or later via **Configure** on the lesson page). Settings are stored per workflow step, not on the tool itself.

## How a custom tool runs safely

- Every run starts a fresh container from the pinned digest with `--pull=never`, `--user=1000:1000`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--pids-limit=256`, `--memory=1g`, `--cpus=2`, and `--log-driver=none`.
- The container attaches only to its own isolated bridge network (`br-ars0n-tools` with inter-container communication disabled), so it can reach the internet and your target, but cannot reach PostgreSQL, the API, the oracle, or other scanners.
- Inputs are filtered through the target's scope rules first; values starting with `-` are left out, and if nothing is in scope, no container starts.
- Containers and any anonymous volumes are removed with `docker rm -f -v` after completion, error, timeout, or cancellation.
- Tool output is shown verbatim under **Results** (and **What it printed**). When a tool gives subdomains, network ranges, root domains, live web servers, or endpoints, its valid in-scope findings join the shared list with source `own:<slug>`.

## Related pages

- [Build your own workflow](./build-your-own-workflow.md)
- [Containers, ports and volumes](../reference/containers-ports-and-volumes.md)
- [How scanners are kept apart](../security/how-scanners-are-kept-apart.md)
