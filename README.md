# ClasFlo release controller

Generic reusable release workflows. Callers must pin a full immutable controller commit SHA. This repository contains no application source, release manifests, cloud project configuration, credentials, or student data.

Preparation uses a build submitter identity; Cloud Build uses a separate image writer. Promotion uses a separate deployment identity. Schema changes fail closed in this prototype until independently authenticated migration evidence is available.
