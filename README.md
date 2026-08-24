# Disscova GitHub Push

A lightweight Cloudflare Worker app that lets you authorize GitHub, upload a ZIP project, inspect its files, and push the project to a selected GitHub repository.

## Setup
1. Create a GitHub App (recommended) or OAuth App.
2. Configure the callback URL to `https://YOUR-DOMAIN.com/auth/callback`.
3. Add the GitHub client ID and secret as Cloudflare Worker secrets.
4. Deploy with Wrangler.
5. Open the app, connect GitHub, select a repository/branch, upload a ZIP, review changes, and push.

The browser extracts ZIP files locally; the Worker handles GitHub authorization and GitHub API calls.
