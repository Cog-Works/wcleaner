# WCleaner website

`site/` is a standalone static site. There is no build step, remote font request or analytics script. The demo uses synthetic data and does not call the desktop app.

Preview from the repository root with `py -m http.server 4189 --bind 127.0.0.1 --directory site` and visit `http://127.0.0.1:4189/`. Check the demo with zero and multiple selections, the protected item, mobile navigation, and the download destination. For video seeking use a static server that supports HTTP byte ranges; Python’s simple server only supports sequential playback.

## Launch film

The hero’s **Watch film** opens a native video dialog with English captions and a transcript. The 720p playback version is loaded on demand. The 1080p60 version is available from the download link, which also works without JavaScript. See the [film project](../film/README.md) for credits, rebuild steps and QA. When republishing, check the `VideoObject` publication date and URLs in `site/index.html`.

## Publish

1. Merge the site into `main`. In GitHub **Settings → Pages**, set the source to **GitHub Actions**.
2. Run **Actions → Publish WCleaner website → Run workflow** on `main`. Re-run it to publish later changes. Only the contents of `site/` are deployed.
3. Verify `https://suryavamsi6.github.io/wcleaner/` and submit `https://suryavamsi6.github.io/wcleaner/sitemap.xml` in Google Search Console and Bing Webmaster Tools. A project subdirectory cannot supply `robots.txt` for the host.

For another domain, replace `https://suryavamsi6.github.io/wcleaner/` in `site/index.html` and `site/sitemap.xml` before publishing. Keep the canonical URL, social card URLs, structured data and sitemap consistent.

## Release checklist

- Check the version badge, GitHub comparison and JSON-LD `softwareVersion` in `site/index.html` against the published tag.
- The Windows link currently lists successful main-branch Setup runs rather than hardcoding a short-lived artifact. When a public installer or Store listing is available, use that permanent URL for the download actions and replace the GitHub build instructions.
- `assets/wcleaner.png` uses the project's 256px Windows icon. The original pixel artwork and `social.png` are local PNG files. The self-hosted Space Grotesk Latin variable font comes from `@fontsource-variable/space-grotesk` 5.3.1; retain the adjacent OFL license.
