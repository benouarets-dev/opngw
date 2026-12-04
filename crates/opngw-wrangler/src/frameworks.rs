//! Framework detection (ADR-0122 §7): which Cloudflare adapter a project deploys with, and the
//! build step its Dockerfile runs before Wrangler packs the output.

use serde::Serialize;

/// A framework a Workers project is built with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Framework {
    /// Stable id (`astro`, `nextjs`, …).
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// The package that deploys it to Workers, if it is not Wrangler alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter: Option<&'static str>,
    /// The build step instead of the `build` script; `None`: the `build` script (if any).
    #[serde(skip)]
    pub build: Option<&'static str>,
}

/// Nitro (Nuxt, Analog, `SolidStart`) builds for Workers with this preset unless set otherwise.
const NITRO: &str = "export NITRO_PRESET=\"${NITRO_PRESET:-cloudflare_module}\" && \
    if [ -f pnpm-lock.yaml ]; then pnpm run build; elif [ -f yarn.lock ]; then yarn run build; \
    else npm run build; fi";

/// What decides a framework: every listed package (dependencies or devDependencies).
type Rule = (&'static [&'static str], Framework);

const fn fw(
    id: &'static str,
    name: &'static str,
    adapter: Option<&'static str>,
    build: Option<&'static str>,
) -> Framework {
    Framework {
        id,
        name,
        adapter,
        build,
    }
}

/// The detection table, first match wins.
const RULES: [Rule; 24] = [
    (&["vinext"], fw("vinext", "vinext", Some("vinext"), None)),
    (
        &["@opennextjs/cloudflare"],
        fw(
            "nextjs",
            "Next.js",
            Some("@opennextjs/cloudflare"),
            Some("npx --no-install opennextjs-cloudflare build"),
        ),
    ),
    (
        &["astro"],
        fw("astro", "Astro", Some("@astrojs/cloudflare"), None),
    ),
    (
        &["@sveltejs/kit"],
        fw(
            "sveltekit",
            "SvelteKit",
            Some("@sveltejs/adapter-cloudflare"),
            None,
        ),
    ),
    (&["nuxt"], fw("nuxt", "Nuxt", Some("nitro"), Some(NITRO))),
    (
        &["@analogjs/platform"],
        fw("analog", "Analog", Some("nitro"), Some(NITRO)),
    ),
    (
        &["@solidjs/start"],
        fw("solidstart", "SolidStart", Some("nitro"), Some(NITRO)),
    ),
    (
        &["@react-router/dev"],
        fw(
            "react-router",
            "React Router",
            Some("@cloudflare/vite-plugin"),
            None,
        ),
    ),
    (
        &["@remix-run/cloudflare"],
        fw("remix", "Remix", Some("@remix-run/cloudflare"), None),
    ),
    (
        &["@tanstack/react-start"],
        fw(
            "tanstack-start",
            "TanStack Start",
            Some("@cloudflare/vite-plugin"),
            None,
        ),
    ),
    (
        &["@tanstack/solid-start"],
        fw(
            "tanstack-start",
            "TanStack Start",
            Some("@cloudflare/vite-plugin"),
            None,
        ),
    ),
    (
        &["rwsdk"],
        fw("redwoodsdk", "RedwoodSDK", Some("rwsdk"), None),
    ),
    (
        &["@builder.io/qwik-city"],
        fw("qwik", "Qwik", Some("@builder.io/qwik-city"), None),
    ),
    (
        &["@qwik.dev/router"],
        fw("qwik", "Qwik", Some("@qwik.dev/router"), None),
    ),
    (
        &["@angular/ssr"],
        fw("angular", "Angular", Some("@angular/ssr"), None),
    ),
    (&["waku"], fw("waku", "Waku", Some("waku"), None)),
    (&["vike"], fw("vike", "Vike", Some("vike"), None)),
    (
        &["@docusaurus/core"],
        fw("docusaurus", "Docusaurus", None, None),
    ),
    (&["gatsby"], fw("gatsby", "Gatsby", None, None)),
    (&["hono"], fw("hono", "Hono", None, None)),
    (
        &["@cloudflare/vite-plugin"],
        fw("vite", "Vite", Some("@cloudflare/vite-plugin"), None),
    ),
    (&["vite"], fw("vite", "Vite", None, None)),
    (&["@angular/core"], fw("angular", "Angular", None, None)),
    (&["next"], fw("nextjs", "Next.js", None, None)),
];

/// The framework of a project from its `package.json` text; `None` for a plain Worker.
#[must_use]
pub fn detect(package_json: Option<&str>) -> Option<Framework> {
    let json: serde_json::Value = serde_json::from_str(package_json?).ok()?;
    let has = |name: &str| {
        ["dependencies", "devDependencies"]
            .iter()
            .any(|section| json[section].get(name).is_some())
    };
    RULES
        .iter()
        .find(|(packages, _)| packages.iter().all(|p| has(p)))
        .map(|(_, framework)| framework.clone())
}

#[cfg(test)]
mod tests {
    use super::detect;

    fn package(deps: &[&str]) -> String {
        let deps: serde_json::Map<String, serde_json::Value> = deps
            .iter()
            .map(|d| ((*d).to_owned(), serde_json::json!("*")))
            .collect();
        serde_json::json!({ "dependencies": deps }).to_string()
    }

    #[test]
    fn adapters_win_over_plain_runtimes() {
        let id = |deps: &[&str]| detect(Some(&package(deps))).map(|f| f.id);
        assert_eq!(id(&["next", "vinext"]), Some("vinext"));
        assert_eq!(id(&["next", "@opennextjs/cloudflare"]), Some("nextjs"));
        assert_eq!(id(&["astro", "@astrojs/cloudflare"]), Some("astro"));
        assert_eq!(id(&["nuxt"]), Some("nuxt"));
        assert_eq!(id(&["hono"]), Some("hono"));
        assert_eq!(
            id(&["react", "vite", "@cloudflare/vite-plugin"]),
            Some("vite")
        );
        assert_eq!(id(&["left-pad"]), None);
        assert_eq!(detect(None), None);
    }

    #[test]
    fn opennext_builds_with_its_own_command() {
        let f = detect(Some(&package(&["next", "@opennextjs/cloudflare"]))).unwrap();
        assert!(f.build.unwrap().contains("opennextjs-cloudflare build"));
    }
}
