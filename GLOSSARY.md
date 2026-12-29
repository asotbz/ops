# ops

The self-hosted Services running on the Host, and how they are deployed, ordered, watched, and alerted on.

## Topology

**Host**:
The single plain Linux machine whose Services this repo manages, declared in the repo's Host list. Its filesystems are not ZFS.
_Avoid_: Server, box, node, its hostname

**Operator**:
The person who administers the Host and edits the repo's secrets; the only one with a sudo account on the Host.
_Avoid_: Admin, owner, a personal or account name

**Stack**:
The unit of deployment: one or more Services plus the Datastores they need, deployed, isolated, and backed up together (e.g. authentik, outline, fuzzbin, edge).
_Avoid_: Project, App Group, umbrella group, app

**Platform Stack**:
A Stack grouped by the role it plays for the other Stacks rather than by app (edge, monitoring, ops). It is the only kind of Stack that may hold more than one app.
_Avoid_: Infra stack, core stack, common

**Service**:
One long-running workload in a Stack, plus any sidecars that exist only to serve it (e.g. Fuzzbin with its gluetun sidecar).
_Avoid_: App, container

**Exposed Service**:
A Service reachable by users through the reverse proxy.

**Protected Service**:
An Exposed Service whose web UI users sign in at the IdP, either through the reverse proxy or through the Service's own IdP support. Its web UI sends users to the IdP by default. Required clients that cannot sign in there use the Service's own sign-in: through a Client Path when the reverse proxy enforces the IdP, or directly when the Service redirects to the IdP itself.
_Avoid_: Authentik-protected, SSO app, behind Authentik

**Client Path**:
A route into a Protected Service that skips the reverse proxy's IdP check so a required non-browser client (e.g. an IPTV player reading ErsatzTV's channels) keeps working; the Service's own sign-in still applies.
_Avoid_: Bypass, hole, auth exception, unauth router

**IdP**:
The identity provider on the Host where users of a Protected Service sign in. It is an Internal Dependency of every Protected Service.
_Avoid_: Authentik (the product, not the role), SSO

**Datastore**:
A Service whose only job is to hold state for the other Services in its Stack (Postgres, Redis); never shared across Stacks.
_Avoid_: Backend, DB container, shared database

## Media

**Library**:
One kind of organized media that Media Servers present (Music Videos, Other Videos, TV). It is filled either by its one Organizer or, when it has none, by hand.
_Avoid_: Collection, share, media folder

**Requester**:
A Service that decides what media to fetch and hands it to a Downloader, but never holds files itself (Fuzzbin for Music Videos).
_Avoid_: Indexer, grabber

**Downloader**:
A Service that fetches media and is responsible for each file until an Organizer takes it over (Fuzzbin for Music Videos). It never changes a Library.
_Avoid_: Download client (when meaning the role), grabber

**Organizer**:
A Service that takes over a Downloader's finished file, places it in its own Library, and is responsible for it from then on (Fuzzbin for Music Videos). It cannot change any other Library. A Library filled by hand (Other Videos, TV) has no Organizer.
_Avoid_: arr, *arr, manager

**Media Server**:
A Service that presents Libraries to users and only reads those it does not organize (ErsatzTV).
_Avoid_: Player, streamer

**Role**:
A part a Service plays in getting media into a Library: Requester, Downloader, Organizer, or Media Server. A Service may hold several Roles (Fuzzbin is the Requester, Downloader and Organizer for Music Videos), and gets only the storage access its Roles need.
_Avoid_: Type, kind

## Live TV

**Provider**:
A paid third party that supplies live TV under one subscription, with its own connection limit and expiry. It is an External Dependency. A Service we run that also feeds Channels (ErsatzTV) is never a Provider.
_Avoid_: Source, upstream, M3U (the format, not the party)

**Channel**:
What a viewer tunes to: a number and name in the guide, played from its Sources in ranked order.
_Avoid_: Stream, station

**Source**:
One Provider's feed that can play a Channel, ranked within that Channel. When the playing Source fails, the Channel fails over to the next one.
_Avoid_: Stream (that is the playback in progress), link, URL

**Primary**:
A Channel's first-ranked Source, which it plays unless that Source fails.
_Avoid_: Main stream, default

**Unsourced Channel**:
A Channel with no Sources, which cannot play at all.

**Single-Provider Channel**:
A Channel whose Sources all come from one Provider, so that Provider failing takes the Channel off the air.

**Event**:
A one-off broadcast at a set time, such as a game or a fight. It is carried on one or more Channels: a Channel published only for it, or regular Channels that air it in their schedule.
_Avoid_: Show, program (those recur), PPV (one kind of Event)

**Guide Source**:
A supplier of program-guide data for Channels, either a Provider or a free third party. It is an External Dependency. Without it a Channel still plays, but viewers cannot see what is on.
_Avoid_: EPG (the format, not the supplier)

**Guide Reach**:
How far ahead of now a Channel's guide data extends. A Channel with a Guide Source but no upcoming programs has a Guide Reach of zero.
_Avoid_: Guide coverage, guide days, lookahead

## Custom code

**Custom Component**:
Code we wrote that runs on the Host, kept only because no upstream or community option covers the need, and generic enough to adopt on another host.
_Avoid_: Script, glue, homegrown exporter

**Repo Tooling**:
Code we wrote that runs only in CI or on a contributor's machine, never on the Host.
_Avoid_: Scripts, helpers

**Retirement Condition**:
The stated upstream or community capability whose arrival makes a Custom Component unnecessary.
_Avoid_: Sunset, deprecation note

## Delivery

**Deploy**:
Making the Host match what the repo's default branch declares for a Stack.
_Avoid_: Sync, rollout, redeploy

**Baseline**:
The settings every Service must carry so that it is safe and observable by default, unless it records an Exemption.
_Avoid_: Template (the template is a starting point; the Baseline is the enforced minimum), defaults

**Exemption**:
A recorded, reasoned waiver of one Baseline item for one Service; an Exemption for an item the Service already meets is invalid.
_Avoid_: Override, exception

**Stray**:
A container, image, volume, or network on the Host that no Stack declares or uses, or a Rollback Volume past its release date. Data that belongs to a Stack is never a Stray, even while nothing uses it.
_Avoid_: Ad-hoc, orphan, leftover

**Rollback Volume**:
The pre-change copy of a volume, kept with the change it serves and a release date, and released once the change is verified. It is never a Backup.
_Avoid_: .bak, safety copy, old volume

**Host Key**:
The age key that decrypts one Host's secrets, held only by that Host's deployer and offline by the Operator; never shared with another Host.
_Avoid_: Shared key, deploy key, SOPS key

**Operator Key**:
The Operator's own age key for editing secrets; one per Operator across every repo, and never held by a Host.
_Avoid_: Editing key, personal key, admin key

## Reliability

**Backup**:
A restic snapshot of a Stack's volumes and database dumps, taken nightly by stack-back and stored offsite; the only authoritative copy of a Stack's data. An app's own scheduled backups are part of its state, not Backups.
_Avoid_: Dump, archive, copy, .bak

**Tier**:
How much it matters when a Service is down: Critical, Warning, or Info.
_Avoid_: Priority, importance, severity

**Critical**:
A Tier whose failure Pages immediately, at any hour (e.g. edge, the IdP, Outline and its Datastores, Backups, doco-cd).

**Warning**:
A Tier whose failure is reported in the Digest, not Paged (e.g. Fuzzbin, ErsatzTV and the other media and download Services).

**Info**:
A Tier that is visible on dashboards only and never notifies.

**Page**:
A notification that demands attention now, delivered to a phone.
_Avoid_: Alert (too broad), ping

**Digest**:
A lower-urgency notification delivered to a chat channel for review at leisure, sent when something goes wrong.

**Reliability Report**:
A scheduled summary of how reliable a Service and its External Dependencies were over a period: the data first, then the actions it suggests. It has its own chat channel, and it is sent because the period ended, not because something went wrong.
_Avoid_: Digest (that one reacts to failures), weekly digest, status report

**Norm**:
A figure's usual value over the preceding four weeks, which a Reliability Report compares the current week against.
_Avoid_: Baseline (that is the settings every Service must carry), average, trend

**Measurement Break**:
A date from which a figure is measured differently, so periods on either side of it cannot be compared. A Norm uses only the weeks after the latest one. An upgrade is not a Measurement Break unless it changes what a figure means.
_Avoid_: Baseline reset, detector change

**Heartbeat**:
A continuous "still alive" signal sent off-Host, whose absence is itself the alarm.
_Avoid_: Watchdog, dead man's switch

**Probe**:
An outside-in check that a Service answers as a user would reach it.
_Avoid_: Health check (that is the Service's own self-report)

**Uptime**:
Whether a Service is serving: for an Exposed Service, its Probes succeed (for a Protected Service, both the redirect to the IdP and an unauthenticated health path); for any other Service, its own health check reports healthy. A running container behind a failing Probe is not up.
_Avoid_: Availability (reserve for Uptime aggregated over a period), up (the scrape metric)

**Availability**:
The share of a period during which a Service had Uptime (e.g. 99.9% over 30 days).

**Dependency**:
Something a Service needs in order to do its job, such as Outline needing the IdP and its Postgres. It is distinct from Startup Order, which only governs readiness at boot.
_Avoid_: Upstream, backend

**Internal Dependency**:
A Dependency that is itself a Service on the Host.

**External Dependency**:
A Dependency outside the Host, whether on another machine or a third party (e.g. a Usenet indexer or the VPN provider behind gluetun).

**Startup Order**:
The sequence in which Services must become ready after the Host boots, so that dependents start only after what they depend on.
_Avoid_: Boot order, dependency chain
