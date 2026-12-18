# CurseForge App — Remote API Protocol Reverse-Engineering Report

> Organized in reading order: application composition → distribution chain → authentication → per-subsystem APIs → reference appendixes.
> All findings come from static binary analysis (JS bundles + .NET IL decompilation) and anonymous read-only probing.

## 0. Samples & Methodology

| Item | Value |
|---|---|
| Starting sample | `CurseForge Windows - Installer.exe` (3,104,176 B, NSIS 3.13, Overwolf OWInstaller bootstrapper) |
| Full application | CurseForge App (OW Electron standalone) `v1.341.0-45244`, 141,779,360 B, sha512 matches the official update manifest; obtained through the official distribution chain (§2) |
| Supporting sample | Overwolf Store WebApp package `app.opk` (v1.341.0.5244, same frontend codebase) |
| Static analysis | JS bundle string/route extraction; 30 `Curse.*.dll` assemblies IL-decompiled with ilspycmd 11.3 (1,856 C# files); string sweep of the 249MB Electron executable |
| Live verification | Anonymous read-only GETs only (update manifest, health check, store catalog, `/v1/games` with/without key comparison) |
| Evidence | Every analyzed binary traces to the official remote distribution endpoints in §2 (installer → `latest.yml` → `setup.exe` / `app.opk`); decompilation with ilspycmd 11.3 (ICSharpCode.Decompiler). The single external file referenced by this report is the DTO dump `dto-appendix.txt` (Appendix B). |

---

## 1. Application Composition

The standalone CurseForge app = **OW Electron shell + frontend bundles + a local .NET plugin host**:

```
CurseForge.exe (249MB, OW Electron shell: Chromium + Overwolf runtime)
└─ resources/app.asar
   ├─ dist/background/background.js   main process + all business services (API calls live here)
   ├─ dist/desktop/desktop.js         desktop window UI
   ├─ dist/game-dashboard/…           in-game overlay UI
   └─ app.asar.unpacked/plugins/curse/win/Curse.Agent.Host.exe (30MB)
        └─ single-file self-contained .NET host bundling 30 Curse.*.dll
           (mod scanning / fingerprinting / install engine / local SQLite DB / HTTP layer)
```

**JS ↔ .NET bridge**: a local WebSocket `ws://127.0.0.1:{port}/{path}`; the .NET entry point is `Curse.Plugin.APIAdapter` (implements IAgentApi/IAgentEvents/IMinecraftDelegate; events include onProjectOperationProgress, onGameInstanceScan*, onModpack*; requests dispatch to `Curse.Plugin.API.Handlers.*RequestHandler`). The app has **no remote WebSocket/long-lived connection** — server status etc. is plain HTTP polling (deduplicated via `pollGate`).

**Source-tree leak**: private repo `gitlab.overwolf.com/curseforge/curseforge-client` (PDB paths inside IL: `/builds/curseforge/curseforge-client/packages/mods-client/…`).

**Custom URL schemes**: `curseforge://`, `cfauth://`, `curseforge-checkout://`; Microsoft login callback `curseforge://ms-auth`.

**Hardcoded keys & IDs** (static, public values inside client artifacts):

| Item | Value | Purpose |
|---|---|---|
| Electron App Extension ID | `cfiahnpaolfnlgaihhmobmnjdafknjnjdpdabpcm` | install/update/store identity |
| OW shell appId | `opehlinhclijgiolplfgaflpcgagcagebjjelade` | shell remote config |
| WebApp UID | `cchhcaiapeikjbdbpfplgmpobbcdkdaphclbmkbj` | OW Store in-client variant (also Mac `efkgmolhjcfeajfainncogimecoajaepbpobacpb`, Linux `pnhpggjfelbelmidfhnebbhfkabchccbheggegjc`, Test `gojadodjonafmggnncfiefiijaanchelkmjphpna`) |
| CF Core API Key | `$2a$10$bL4bIL5pUWqfcO7KQtnMReakwtfHbNKh6v1uTpKlzhwoueEJQnPnm` | `x-api-key` header (verified working) |
| Microsoft OAuth clientId | `d5b2e079-2c2c-4ade-9dab-1c1eb204162a` | Minecraft account login |
| Tebex store public token | `twxn-61a4fb680f027a6628c78299d07c97f040631efa` | subscription store |
| Sentry DSNs ×3 | JS `…1bc5fb884eaf4e45ac01118315992b42@apps-errors.overwolf.com/2`; .NET `…bc5323b3557e424394f7f73936a39dcb@…/3`; installer `…70427648ab9646b7aa71761fc3d7bcab@client-errors.overwolf.com/167` | crash reporting |

Key injection chain (IL-confirmed): JS constant → `CommunicationSettings.LegendaryKey` → assigned to `CfCore.Ak` at `CurseAppWrapper.cs:116`; the `<#CFCORE_TEMPLATE_PARAM#>` literal inside the DLL is a build-time placeholder always overwritten at runtime.

---

## 2. Distribution & Update Chain

The 3MB installer = NSIS shell + `OWInstaller.exe` (.NET) + a WebView2 install UI. Launch parameters carry:
`Sel=0&Extension={extId}&Name=CurseForge%20Windows&UtmTerm=<base64 {"domain":"cf-web","userId":…}>&Referer=www.curseforge.com&Browser=…`

| Stage | Endpoint | Notes |
|---|---|---|
| Fetch installer by ID | `GET https://download.overwolf.com/install/Download?ExtensionId={extId}` → 302 → `/installer/prod/{hash}/CurseForge%20Windows%20-%20Installer.exe` | verified |
| OW client update metadata | `GET https://updates.overwolf.com/install/update?` → `{currentVersion, updateVersionInfo64.fullSetup{url,md5}, phasedPercent…}` | verified 200 |
| OW client full package | `https://setup.overwolf.com/{version}/OverwolfSetup.7z` | md5-checked |
| Electron app update feed | `GET https://electron-updates.overwolf.com/electron-updates/electron/{extId}/latest.yml` → `{version, files[{url,sha512,size,blockMapSize}], releaseNotes}` | verified 200; block-map differential updates supported |
| Electron full package | `https://appsdl.overwolf.com/prod/apps/{extId}/{version}/setup.exe` (CloudFront) | sha512 verified |
| Store catalog | `https://apps.overwolf.com/prod/OWStoreExtentions.json[.gz]`; mirror `https://d16bv4fprkw6sn.cloudfront.net/prod/OWStoreExtentions.json.gz` | verified 200 (964 apps; DownloadURL/version/Phasing rollout) |
| Per-app metadata | `https://apps.overwolf.com/prod/{channel}/{appId}.json[.gz]` | |
| WebApp package | `https://appsdl.overwolf.com/prod/apps/{uid}/{version}/app.opk` (ZIP: manifest + dist bundles + Curse.*.dll) | downloaded & unpacked |
| Store artwork | `https://storeapi.overwolf.com/asset/logo-image/{appId}`, `/asset/tile-image/{appId}` | |
| Game detection DB | `https://content.overwolf.com/Installer/gamelist.json` (v18, registry/path detection rules) | verified 200 |
| Shell remote config | `https://electronapi.overwolf.com/config` | native layer of CurseForge.exe |
| Direct-download fallback page | `https://content.overwolf.com/downloads/setup/latest/regular.html` | |
| Installer telemetry/logs | `analytics.overwolf.com`, `analyticsnew.overwolf.com`, `tracking.overwolf.com/tracking/InsertStats`, `google-analytics.com/__utm.gif`, `newlog.overwolf.com/LogSystem/{Logs,LogFiles?LogId=}`, `ow-file-upload.overwolf.co?type=&appId=&origin=` | |
| Connectivity self-check | `https://1.1.1.1/dns-query?name=` (DoH), `https://health.overwolf.com/v1/status` | |
| Installer consent (CMP) | `content.overwolf.com/cmp/v3/{vendor-list.json,gac/gac.json}`, `features.overwolf.com/{get-supported-consent,experiments/cmp-eu-only}` | |
| Misc | `app-referrals.overwolf.com/referrals/install`, `prmtns.overwolf.com`, `accountsps.overwolf.com`, `client.overwolf.com`/`xmpp.overwolf.com` (legacy client remnants) | |

---

## 3. Authentication

### 3.1 CurseForge account (OIDC)

Config (embedded `envs.production.login`): `loginApiBaseUrl=https://sso.curseforge.com`, `redirectUri=https://curseforge.overwolf.com/auth/v3/login-start.html`, 24h refresh interval.

| Step | Call | Notes |
|---|---|---|
| Login | open `https://curseforge.overwolf.com/auth/v3/login-start.html`; returns via `cfauth://`/`curseforge://` deep link | yields access/refresh/id tokens |
| User info | `GET https://sso.curseforge.com/oidc/me`, header `authorization: Bearer {accessToken}` | returns `{sub, nickname, picture, email, cf_token}`; **`cf_token` is also a JWT claim of the id_token**, decoded and cached by the client |
| Refresh | `GET https://client-auth.curseforge.com/auth/refresh`, `authorization: Bearer {accessToken}` | returns a new token triple |
| Logout | `GET https://client-auth.curseforge.com/auth/local-logout` | |

Tokens are stored encrypted locally (`{encrypted:true, accessToken:…}`). `cf_token` is the `Authorization: Bearer` credential for CF Core write/personalized calls.
Legacy model (IL): `ServiceProxy{Token, Scheme, UserID, SessionID, SubscriptionToken, IsMerged}` plus `LoginUserOffline()` offline fake-user fallback.

### 3.2 Minecraft account chain (Microsoft → Xbox → XSTS → MC Services)

Config `authentication.{microsoft,xbox,mojang}`:

1. **Microsoft** (either flow):
   - Device-code flow: `POST https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode` → poll `POST …/oauth2/v2.0/token` (`grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=…`, handling `authorization_pending/authorization_declined/DeviceCodeExpired`)
   - Browser PKCE flow: authorize at `…/oauth2/v2.0/authorize` with `client_id=d5b2e079-2c2c-4ade-9dab-1c1eb204162a`, `scope=XboxLive.signin XboxLive.offline_access openid`, `redirect_uri=curseforge://ms-auth`; exchange via `grant_type=authorization_code&code&code_verifier`
2. **Xbox Live**: `POST https://user.auth.xboxlive.com/user/authenticate` → `{Token, DisplayClaims.xui[0].uhs}`
3. **XSTS**: `POST https://xsts.auth.xboxlive.com/xsts/authorize`
4. **MC login**: `POST https://api.minecraftservices.com/authentication/login_with_xbox` → MC token
5. **Ownership**: `GET https://api.minecraftservices.com/entitlements/mcstore` (Bearer)
6. **Profile**: `GET https://api.minecraftservices.com/minecraft/profile` (client-cached 300s)

Profile operations (all `Authorization: Bearer {mcToken}`):

| Operation | Call |
|---|---|
| Change skin | `POST /minecraft/profile/skins` |
| Reset to default skin | `DELETE /minecraft/profile/skins/active` |
| Delete a skin | `DELETE /minecraft/profile/skins/{id}` |
| Equip cape | `PUT /minecraft/profile/capes/active`, `{capeId}` |
| Unequip cape | `DELETE /minecraft/profile/capes/active` |
| Name availability | `GET /minecraft/profile/name/{name}/available` → `{status}` (errors treated as DUPLICATE) |
| Change name | `PUT /minecraft/profile/name/{name}` |

---

## 4. CF Core API (api.curseforge.com, internal codename "elerium")

### 4.0 Common conventions (IL: BaseWebServiceClient / EleriumCommunicationLayer)

```
Base URL: https://api.curseforge.com     (config key webAddons.cfCoreHost, overridable via --cfcoreUrl)
Headers:  x-api-key: $2a$10$bL4bIL5pUWqfcO7KQtnMReakwtfHbNKh6v1uTpKlzhwoueEJQnPnm
          user-agent: {AppUA}
          Accept/Content-Type: application/json (Newtonsoft serialization)
          Authorization: Bearer {cf_token}     ← only for authenticated/personalized calls
Errors:   non-2xx → ServiceResponse{StatusCode}; 404 → null; otherwise ServerRequestException;
          offline → OfflineNetworkException (NetworkManager connectivity watcher)
Retries:  axios-retry Fixed strategy (retries≈2, delay≈1000ms); server-hosting calls time out at 10s
```

Verified: `GET /v1/games` without key → **403**; with key → **200** (game catalog JSON, `assets.iconUrl` on `media.forgecdn.net`).

### 4.1 Content catalog & files (v1/v2, full route set of .NET AddonServiceClient)

| Route | Method/body | Response contract |
|---|---|---|
| `v2/mods/{modId}` | GET | `ModResponse{data:Mod}` |
| `v2/mods/get-mods-by-ids` | POST `{modIds:int[]}` | `ModsResponse` |
| `v1/mods/{modId}/description` | GET | description HTML |
| `v1/mods/{modId}/files` | GET, query `pageSize/index[/gameVersionTypeId/modLoaderType/gameVersionFlavorId]` | `ModFilesResponse` |
| `v1/mods/{modId}/files/{fileId}` | GET | `ModFileResponse{data:ModFile}` |
| `v1/mods/{modId}/files/{fileId}/changelog` | GET | |
| `POST v1/mods/files` | `{fileIds:int[]}` | `ModFilesByIdsResponse` |
| `v1/categories` | GET `{gameId}` or `{gameId, classesOnly:true}` | |
| `v1/games/{gameId}/versions` | GET | |
| `v1/minecraft/version` | GET | `MinecraftVersionsResponse{data:[MinecraftGameVersion{id,versionString,jarDownloadUrl,jsonDownloadUrl,approved,…}]}` |
| `v1/minecraft/modloader?includeAll=true` | GET | `MinecraftModloadersResponse` |
| `v1/minecraft/modloader/{key}` | GET | `MinecraftModLoaderVersion{forgeVersion,name,type,downloadUrl,filename,installMethod,latest,recommended,versionJson,librariesInstallLocation,minecraftVersion,additionalFilesJson,installProfileJson}` — Forge/Fabric/NeoForge/Quilt install manifests are all server-mirrored |
| `legacy/game?supportsAddons=true` | GET | `List<Game>` (game catalog) |
| `legacy/game/timestamp`, `v1/minecraft/version/timestamp`, `v1/minecraft/modloader/timestamp` | GET → `DateTime` | local-cache invalidation |

Key `ModFile` fields: `id, fileName, fileDate, fileLength, releaseType(1 Release/2 Beta/3 Alpha), fileStatus, downloadUrl, gameId, exposeAsAlternative, alternateFileId, serverPackFileId, dependencies[{modId,relationType}], isAvailable, modules[{foldername,fingerprint}], fileFingerprint, gameVersions[], sortableGameVersions[], modId, hashes[{algo:1=SHA1/2=MD5,value}], isEarlyAccessContent` (full field list: Appendix B).

### 4.2 Search & discovery (v2)

| Route | Method | Notes |
|---|---|---|
| `v2/mods/search` | GET | public search; query params below |
| `v2/mods/app-search` | POST | in-app search: body = search params + `excludeModIds`/`limitToModIds`; headers `Authorization: Bearer {cf_token}` + browser UA |
| `v2/mods/app-highlights` | GET `{gameId}` | highlights rail |
| `v2/games/{gameId}/additional-client-featured-projects` | GET | extra client featured projects |
| `v2/users/by-displayName/{name}/profile` | GET | author profile |
| `v2/users/{userId}/projects` | GET (query may include `name` filter) | author projects |
| `v2/users/{userId}/projects/class-filters` | GET | category filters |

`v2/mods/search` query parameters (`SearchUrlBuilder.buildParams`, nulls omitted): `categoryIds` (JSON array string), `classId`, `gameId`, `gameVersions` (JSON array), `primaryAuthorId`, `pageSize`, `index`, `searchFilter`, `sortField`, `sortOrder`, `gameVersionTypeId`, `modLoaderTypes` (JSON array), `clientCompatible`, `slug`.

### 4.3 Fingerprint matching (local files → cloud mod library; the core identification mechanism)

**Algorithm** (IL: Curse.Hashing/MurmurHash2.cs, matching the public CurseForge fingerprint spec): 32-bit MurmurHash2, seed=1, m=1540483477; **normalization**: strip all `\t \n \r space` bytes before length/mixing; `h = seed ^ normalizedLength`, mix per 4 little-endian bytes, tail handling, finalize `h^=h>>13; h*=m; h^=h>>15`.

**Flow** (Radium FingerprintManager, includes CMOD2 module-level fingerprints):
1. Scan the instance folder → normalized Murmur2 per file → `long[]`
2. `POST v1/fingerprints/{gameId}` body `{fingerprints:long[]}` → `FingerprintMatchResult{exactMatches, exactFingerprints, partialMatches,…}` (`FingerprintMatch{id:projectId, file:ModFile, latestFiles:ModFile[]}`)
3. Unmatched folders → `POST v1/fingerprints/fuzzy/{gameId}` body `{gameId:int, fingerprints:[{foldername, fingerprints:long[]}]}` → folder-level fuzzy matching (modpack recognition)
4. Validation: minimum valid-module count; matches carrying MD5 are re-verified locally; cross-game matches discarded

### 4.4 Download negotiation & CDN

`GET v1/mods/{modId}/files/{fileId}/download-info[?updateFrom={oldFileId}]` → `DownloadDetails[]`:

```
type: 1=Default | 2=Diff | 3=Compression7z    (full / differential / 7z-compressed)
fileLength, fileSizeOnDisk, downloadUrl, extraJsonData
hashes: [{algo: SHA1=1 | MD5=2, value}]
```

**Download request headers** (IL: ProjectFileDownloadHeadersBuilder):

```
User-Agent: {AppUA}
x-api-key: {CfCore.Ak}
Referer: app://curseforge-{electron|overwolf}-app-{win|mac|linux}
x-elerium-packfileid: {parentModpackProjectId}   ← attached when a file is downloaded as part of a modpack (download attribution)
```

**CDN family**:

| Host | Form | Purpose |
|---|---|---|
| `mediafilez.forgecdn.net` | `/files/{floor(fileId/1000)}/{fileId%1000}/manifest.json`; `/java-dist/{path}`; `/java-dist/cacerts-8u312-cf-11997` | file manifests, Java runtimes & CA bundle |
| `media.forgecdn.net` | `/game-box-art/{gameId}_{uuid}.png` | game artwork (inside /v1/games responses) |
| `client.forgecdn.net` | legacy file CDN base (.NET default PrimaryStaticHost) | compatibility |
| `mcservers.forgecdn.net` | `/servers/api/servers` | public server list |
| `mrkt.forgecdn.net` | `/app-vids/onboarding_videos.json` | onboarding videos |

MC library mirror priority (IL: MavenPackageStringBase.LibraryMirrors): `https://modloaders.forgecdn.net.com/maven/` (**as literally compiled — suspected official typo**; a separate `CurseForgeCdnUrlFixExtensions` rewrites the historic bad domain `modloaders.cursecdn.com` → `modloaders.forgecdn.net`) → `https://repo1.maven.org/maven2/` → `http://files.mincraftforge.com/maven/` (also a verbatim typo) → `https://libraries.minecraft.net/`.
MC launcher fallbacks: `launchermeta.mojang.com/v1/products/launcher/{hash}/windows-x86.json`, `mjlauncher.forgecdn.net/v1/objects/{sha1}/Minecraft.exe` (forgecdn mirror).

### 4.5 Modpack/server sharing (S3 presigned upload)

Three-step flow (confirmed from both IL and JS):
1. `POST v1/shared-profile/generate-upload-url` body `{fileSize}` + Bearer → `{uploadUrl, fields, guid}` (guid = s3Path); **>1GB returns 413** ("Modpack size exceeds the limit of 1GB")
2. .NET `radiumApi.uploadFile {Url:uploadUrl, FilePath, OperationId, CustomHeaders:fields}` → multipart upload to uploadUrl (S3 presigned POST)
3. `POST v1/shared-profile/generate-code` body `{guid}` + Bearer → share code
Consumption: `GET v1/shared-profile/{code}`, `GET v1/shared-profile/{code}/metadata`.
The `v1/shared-server/*` family (generate-upload-url / generate-code / {code} / {code}/metadata) is isomorphic; `GET v1/shared-server/{code}` returns an `address`.

### 4.6 Instance sync & backup (addonsync, Bearer=cf_token)

`GET legacy/addonsync` (fetch sync config); POSTs: `legacy/addonsync/group/create`, `group/join`, `group/leave`, `snapshot`, `transactions`, `backup` (user backup, `logBody:false` — sensitive payloads are not logged).
Business error codes: `UnknownException=2, NoMatchingFiles=3, NoChangeDetected=4, FingerprintMismatch=5`.

### 4.7 Crash reporting

`POST legacy/crash-logging/{projectId}` body `{timestamp:ISO8601, report:…}`, headers `Authorization: Bearer {cf_token}` + `user-agent`; `retry:false, logBody:false`.

---

## 5. CurseForge Server-Hosting API (api.curseforge.com/v1/curseforge-servers/*)

Direct axios calls, header `Authorization: Bearer {cf_token}` (`bearerHeaders`), 10s timeout, `pollGate` polling dedup.

| Call | Notes |
|---|---|
| `GET /v1/curseforge-servers/mod-search?query={q}&game=minecraft&source=curseforge&type=MODPACK&limit=20&page={n}` | installable modpack search (anonymous OK) |
| `GET /v1/curseforge-servers/mod-search/{id}` | modpack versions |
| `GET /v1/curseforge-servers/plans` | plans (price totalPrice/currency) |
| `GET /v1/curseforge-servers/regions` | regions (each has `pingUrl`; client measures latency) |
| `POST /v1/curseforge-servers/checkout/generate-url` body `{…order, username:nickname}` → `{checkoutUrl}` | Tebex checkout redirect (callback `curseforge-checkout://`) |
| `GET /v1/curseforge-servers/servers/my-servers?limit=50&page={n}` | my servers |
| `GET /v1/curseforge-servers/servers/{serverId}` | details (polled) |
| `GET /v1/curseforge-servers/servers/{serverId}/public` | public info (incl. modData) |
| `GET /v1/curseforge-servers/servers/{serverId}/backups` | backup availability |
| `POST /v1/curseforge-servers/servers/{serverId}/change-plan-quote` `{planId}` | plan-change quote |
| `POST /v1/curseforge-servers/servers/{serverId}/change-plan` `{planId}` | change plan |
| `POST /v1/curseforge-servers/servers/{serverId}/{action}` body `{installableId, versionId, backupWorld}` | swap server modpack |

Related: `https://mcservers.forgecdn.net/servers/api/servers` (public list), `https://www.curseforge.com/servers/minecraft/game/{…}` (web).

---

## 6. Website BFF (www.curseforge.com/api/v1, config key cfWebApiUrl, overridable via --cfWebApiUrl)

App UA; write operations carry `Authorization: Bearer` (`buildAuthorizedHeaders`).

| Call | Notes |
|---|---|
| `GET /api/v1/mods/{modId}/app-comments?page={n}&size={n}` | in-app comment list |
| `GET /api/v1/mods/{modId}/pinned-comment` | pinned comment |
| `POST /api/v1/app-comments` body `{entityId, body, bodyType, parentId}` | post comment (429 → RateLimited) |
| `PUT /api/v1/app-comments/{commentId}` `{entityId, body, bodyType}` | edit |
| `DELETE /api/v1/app-comments/{commentId}` | delete |
| `POST /api/v1/app-comments/{commentId}/report` `{userId, reportReasonId, reportText}` | report comment |
| `GET /api/v1/reporting/reasons` | report-reason enum |
| `GET /api/v1/users/favorites` (authorized) | my favorites |
| `POST /api/v1/users/{projectId}/favorite` `{isFavorite:bool}` | favorite/unfavorite |
| `GET /api/v1/users/by-id/{userId}/favorites?gameVersionTypeIds=…` | another user's favorites |
| `GET /api/v1/users/by-id/{userId}/favorites/filters` | favorite filters |

---

## 7. Subscriptions & Payments (Tebex)

Config `envs.production.subscription`: `tebexApiUrl=https://subscriptions-api.overwolf.com`, `tebexStorePublicToken=twxn-61a4fb680f027a6628c78299d07c97f040631efa`, 24h periodic check.

- `GET {tebexApiUrl}/subscriptions` (`authorization: Bearer {accessToken}`) → subscription status
- `{tebexApiUrl}/checkout`, `{tebexApiUrl}/packages` — ordering/plans
- Web side: `portal.tebex.io/subscriptions`, `checkout.tebex.io/payment-history/login`, `checkout.tebex.io/terms`

---

## 8. Game-Support Extensions & Remote Config

- **Extension registry** (.cfext; game support is modularized — which is why the Electron build doesn't embed the Sims4/UE4SS modules):
  - Catalog: `GET https://curseforge.overwolf.com/app/extensions/v1/channels/{channel}/catalog.json` (channel=production/alpha; internal setting `extension-registry-channel` can switch; catalog contains `games[]`)
  - Package: `{base}/games/{gameSlug}/{version}/{gameSlug}-{version}.cfext`
  - In-extension assets: `{base}/games/{gameSlug}/{version}/{relativePath}`
- Game logos: `https://curseforge.overwolf.com/app/games/{slug}/assets/logo.webp` (19 titles: minecraft, world-of-warcraft, the-sims-4, stardew-valley, palworld, hytale, subnautica-2, …)
- Client overrides: `GET https://curseforge.overwolf.com/downloads/ow-client-overrides-v2.json` (refresh 14,400,000ms = 4h)
- Feature flags / A-B: `https://features.overwolf.com/experiments/…`
- Release notes: base init `https://console-api.overwolf.com/v1/apps/{appId}/versions` → `GET /{version}/release-notes/{channel}`
- Ops configs: `content.overwolf.com/curseforge/app/campaigns/config/campaign-config.json` (verified 200 `{}`), `…/config/modpack-images-config.json`; onboarding videos `mrkt.forgecdn.net/app-vids/onboarding_videos.json`
- Health: `GET https://health.curseforge.com/app/monitorStatus.json` → verified `{"warning":[],"critical":[]}` (drives maintenance banners)
- UE4SS loader: `https://curseforge.overwolf.com/app/modloaders/ue4ss/UE4SS_v3.0.1-944-g0196ef29.zip` (plus GitHub releases mirror)
- Shell layer (native CurseForge.exe): `electronapi.overwolf.com/config`, `content.overwolf.com/monsdk/electron/latest/cmp/22.3.27/{cmp.html,ow-cmp-v2.html}`, `www.overwolf.com/monsdk/electron/latest/adview.html`

---

## 9. Minecraft / Java Resources

| Endpoint | Purpose |
|---|---|
| `launchermeta.mojang.com/mc/game/version_manifest.json` | MC version manifest |
| `libraries.minecraft.net/` | official libraries |
| `resources.download.minecraft.net/{hash}` | assets |
| `textures.minecraft.net/texture/{hash}` | skins/capes |
| `api.adoptium.net/v3/assets/latest/{featureVer}/hotspot?…`, `/v3/assets/version/[{semverRange}]?…` | Java runtime resolution (query assembled per platform) |

---

## 10. Telemetry, Crashes & Logs

| Endpoint | Form (IL-confirmed) | Notes |
|---|---|---|
| `GET {analyticsUrl}/analytics/Counter?Name={event}&MUID={machineId}&owver={version}&Extra={urlencode(JSON)}` | analyticsUrl=`https://analyticsnew.overwolf.com`; Extra = event fields + `{app_ver, os_ver, app_type}` | Overwolf analytics pipeline (AnalyticsService) |
| `GET https://antracks.curseforge.com/t?data={urlencode("muid={m}&uid={u}&packs={camelCaseJSON}")}` | packs=`[{id:projectId, count:playedCount, lastPlayed}]` | Curse modpack statistics |
| `tracking.overwolf.com/tracking/…` (config trackingUrl) | OW events | |
| Sentry frontend | `POST https://apps-errors.overwolf.com/api/2/envelope/?sentry_version=…`, release=`overwolf-1.341.0-45244`, with sentry-dbid | |
| Sentry plugin | same host, project `/3` | |
| Sentry installer | `client-errors.overwolf.com/167` | |
| Log upload | `newlog.overwolf.com/LogSystem/Logs`, `/LogSystem/LogFiles?LogId={id}` | |
| GA pixel | `google-analytics.com/__utm.gif?{params}` (installer) | |

**Ads** (limitable in privacy settings): `content.overwolf.com/libs/ads/latest/owads.min.js`, `c.amazon-adsystem.com/aax2/apstag.js`, `securepubads.g.doubleclick.net/tag/js/gpt.js`; the manifest carries `protocol_override_domains: googlesyndication→http`.

---

## 11. Endpoint Index (by host)

```
api.curseforge.com            CF Core v1/v2 + legacy/* + /v1/curseforge-servers/*   [x-api-key required, Bearer optional]
www.curseforge.com            /api/v1/* BFF (comments/favorites/reporting) + /servers/* pages
sso.curseforge.com            /oidc/me (OIDC userinfo incl. cf_token)
client-auth.curseforge.com    /auth/refresh, /auth/local-logout
antracks.curseforge.com       /t?data= tracking
health.curseforge.com         /app/monitorStatus.json
links.curseforge.com          /cf-legends, /featured-blog short links
authors./blog./support.curseforge.com  portals & docs (Freshdesk)
curseforge.overwolf.com       /app/extensions/v1/*, /app/games/*, /app/assets/*, /app/modloaders/ue4ss/*,
                              /auth/v3/login-start.html, /downloads/ow-client-overrides-v2.json
api.overwolf.com              OW API root (installer-overridable)
apps.overwolf.com             /prod/OWStoreExtentions.json[.gz], /prod/{channel}/{appId}.json[.gz]
d16bv4fprkw6sn.cloudfront.net store catalog mirror
download.overwolf.com         /install/Download?ExtensionId= → 302 /installer/prod/{hash}/…
appsdl.overwolf.com           /prod/apps/{extId}/{version}/setup.exe, …/app.opk (CloudFront d2jyyj6l6690ap)
setup.overwolf.com            /{version}/OverwolfSetup.7z
updates.overwolf.com          /install/update?
electron-updates.overwolf.com /electron-updates/electron/{extId}/latest.yml
electronapi.overwolf.com      /config (Electron shell config)
storeapi.overwolf.com         /asset/logo-image/{id}, /asset/tile-image/{id}
console-api.overwolf.com      /v1/apps/{appId}/versions/{ver}/release-notes/{ch}
subscriptions-api.overwolf.com /subscriptions, /checkout, /packages
features.overwolf.com         /experiments/*, /get-supported-consent
content.overwolf.com          /Installer/gamelist.json, /Installer/webapp5/progress.html, /cmp/v3/*,
                              /monsdk/electron/latest/*, /curseforge/app/*, /libs/ads/latest/owads.min.js,
                              /downloads/setup/latest/regular.html
analytics.overwolf.com / analyticsnew.overwolf.com / tracking.overwolf.com   telemetry
newlog.overwolf.com / ow-file-upload.overwolf.co   log/file upload
apps-errors.overwolf.com / client-errors.overwolf.com   Sentry
health.overwolf.com           /v1/status
legal.overwolf.com            /docs/overwolf/… (EULA/privacy/cookies)
curseforge-ideas.overwolf.com / cfalpha.ideas.aha.io   feedback portals
mediafilez./media./client./mcservers./mrkt.forgecdn.net   CF CDN family
login.microsoftonline.com     /consumers/oauth2/v2.0/{devicecode,token,authorize}
user.auth.xboxlive.com / xsts.auth.xboxlive.com   Xbox auth chain
api.minecraftservices.com     /authentication/login_with_xbox, /entitlements/mcstore, /minecraft/profile[/*]
launchermeta.mojang.com / libraries.minecraft.net / resources.download.minecraft.net / textures.minecraft.net
api.adoptium.net              /v3/assets/* (Java)
checkout.tebex.io / portal.tebex.io   payment portals
```

---

## 12. Appendixes

### A. Reproduction commands

```bash
# App update manifest
curl -s https://electron-updates.overwolf.com/electron-updates/electron/cfiahnpaolfnlgaihhmobmnjdafknjnjdpdabpcm/latest.yml

# CF Core (requires the app-level key)
KEY='$2a$10$bL4bIL5pUWqfcO7KQtnMReakwtfHbNKh6v1uTpKlzhwoueEJQnPnm'
curl -s -H "x-api-key: $KEY" https://api.curseforge.com/v1/games | head -c 400   # 200
curl -s https://api.curseforge.com/v1/games                                     # 403

# Read-only config/status
curl -s https://health.curseforge.com/app/monitorStatus.json                    # {"warning":[],"critical":[]}
curl -s https://updates.overwolf.com/install/update?                            # OW client update JSON
curl -s https://d16bv4fprkw6sn.cloudfront.net/prod/OWStoreExtentions.json.gz | gunzip | head
```

### B. DTO quick reference

98 types across `Curse.Server.Contract` + `Curse.Client.Contract` with JSON field names and enum values: see `dto-appendix.txt` (the one external file this report references).
Key enums: `ModLoaderType{Any,Forge,Cauldron,LiteLoader,Fabric,Quilt,NeoForge}`; `ModLoaderInstallMethod{ForgeInstaller=1,ForgeJarInstall,ForgeInstaller_v2,FabricInstaller,QuiltInstaller,NeoForgeInstaller}`; `DownloadInfoType{Default=1,Diff,Compression7z}`; `HashType{SHA1=1,MD5=2}`; `GameDetectionHintType{Registry=1,FilePath}`.

### C. Evidence & provenance

All analyzed artifacts originate from the official remote distribution chain — no local inputs beyond the user-supplied bootstrapper:

| Artifact | Provenance |
|---|---|
| Bootstrapper installer | `https://download.overwolf.com/install/Download?ExtensionId=cfiahnpaolfnlgaihhmobmnjdafknjnjdpdabpcm` (302 → signed installer) |
| Full app (Electron) | `https://appsdl.overwolf.com/prod/apps/cfiahnpaolfnlgaihhmobmnjdafknjnjdpdabpcm/1.341.0-45244/setup.exe` (URL from the `latest.yml` update feed), unpacked: NSIS → `app-64.7z` → `app.asar` |
| WebApp package | `https://appsdl.overwolf.com/prod/apps/cchhcaiapeikjbdbpfplgmpobbcdkdaphclbmkbj/1.341.0.5244/app.opk` (plain ZIP) |
| .NET plugin assemblies | loose `Curse.*.dll` set inside `app.opk` (`plugins/curse/`); the Electron build bundles the same 30 assemblies inside `Curse.Agent.Host.exe` |
| Decompiler | ilspycmd 11.3.0.10298 (ICSharpCode.Decompiler engine; ILSpy project — github.com/icsharpcode/ILSpy) |
| DTO field dump | `dto-appendix.txt` (98 types, generated from the decompiled contracts) |

### D. Analysis boundary (static analysis is exhausted; these need live traffic capture)

- Server-side response fields of authenticated write APIs (shared-profile upload responses, curseforge-servers mutations, subscription changes) — require a valid account behind a proxy
- `v2/mods/app-search` server-side ranking weights (black box)
- Real-time ad bidding/fill logic lives inside the cloud-versioned `owads.min.js`
