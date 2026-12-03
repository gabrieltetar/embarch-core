use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Where Core keeps its state, chosen once at start by `run`'s flags
/// (decision 129). `Legacy` is every path under `embarch_topology::local_machine_data_dir()`, as before
/// the flags existed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreLayout {
    /// Neither flag: today's layout, reported as `development`.
    Legacy,
    /// `--service`: the signing key, `public-key`, both logs and the identity
    /// store in `<data dir>/store/`; tokens and results stay in the data dir.
    Service,
    /// `--store <dir>`: everything, tokens and results included, in `<dir>`.
    Development(PathBuf),
}

impl StoreLayout {
    /// `service` for `--service`, else `development`.
    pub fn mode(&self) -> &'static str {
        match self {
            StoreLayout::Service => "service",
            _ => "development",
        }
    }

    fn store_in(&self, data: PathBuf) -> PathBuf {
        match self {
            StoreLayout::Legacy => data,
            StoreLayout::Service => data.join(STORE_DIR),
            StoreLayout::Development(dir) => dir.clone(),
        }
    }

    fn tokens_in(&self, data: PathBuf) -> PathBuf {
        match self {
            StoreLayout::Development(dir) => dir.clone(),
            _ => data,
        }
    }

    fn logs_in(&self, data: PathBuf) -> PathBuf {
        match self {
            StoreLayout::Development(dir) => dir.join(LOGS_DIR),
            _ => data.join(LOGS_DIR),
        }
    }
}

/// The store's folder name under the data directory with `--service`.
pub const STORE_DIR: &str = "store";

const LOGS_DIR: &str = "logs";

static LAYOUT: std::sync::OnceLock<StoreLayout> = std::sync::OnceLock::new();

/// The layout this process runs with; `Legacy` until [`init_store`] says otherwise.
pub fn layout() -> &'static StoreLayout {
    LAYOUT.get_or_init(|| StoreLayout::Legacy)
}

/// `service` or `development`: what `GET /status` and the challenge answer call this Core.
pub fn mode() -> &'static str {
    layout().mode()
}

/// Fixes the layout for this process and points the identity store at
/// `<store>/topology` (`embarch-topology`'s `set_data_dir`). `--service` never
/// creates its store: a missing one is a start failure naming the elevated
/// install. `--store` creates its folder. Called once, before anything reads a
/// path; `Legacy` changes nothing.
pub fn init_store(layout: StoreLayout) -> Result<()> {
    match &layout {
        StoreLayout::Legacy => {}
        StoreLayout::Service => {
            require_store(&layout.store_in(embarch_topology::local_machine_data_dir()?))?;
        }
        StoreLayout::Development(dir) => {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed to create the development store {}", dir.display()))?;
        }
    }
    if layout != StoreLayout::Legacy {
        embarch_topology::hardware::set_data_dir(store_dir_of(&layout)?.join("topology"))?;
    }
    LAYOUT
        .set(layout)
        .map_err(|_| anyhow::anyhow!("the store layout was already chosen for this process"))
}

/// `--service` never creates its store; the elevated install does.
fn require_store(store: &Path) -> Result<()> {
    anyhow::ensure!(
        store.is_dir(),
        "the service store {} does not exist; `run --service` never creates it. \
         It is made by the elevated install (run the installer from an elevated shell)",
        store.display()
    );
    Ok(())
}

fn store_dir_of(layout: &StoreLayout) -> Result<PathBuf> {
    Ok(layout.store_in(embarch_topology::local_machine_data_dir()?))
}

/// Holds `signing-key`, `public-key`, `run-log.jsonl`, `call-log.jsonl`,
/// `flashed-images.jsonl` and `topology/`.
pub fn store_dir() -> Result<PathBuf> {
    store_dir_of(layout())
}

/// Where the token pair lives.
pub fn token_dir() -> Result<PathBuf> {
    Ok(layout().tokens_in(embarch_topology::local_machine_data_dir()?))
}

/// The root of `<id>/` run directories (`study_results/`).
pub fn results_root() -> Result<PathBuf> {
    Ok(layout().tokens_in(embarch_topology::local_machine_data_dir()?).join("study_results"))
}

pub fn log_dir() -> Result<PathBuf> {
    Ok(layout().logs_in(embarch_topology::local_machine_data_dir()?))
}

/// The agent's token file: `token_dir()/token`. The one file every existing
/// caller discovers (`embarch-token.md` §2).
fn token_file_path() -> Result<PathBuf> {
    Ok(token_dir()?.join("token"))
}

/// The person's token file, beside the agent's: `token_dir()/person-token`.
fn person_token_file_path() -> Result<PathBuf> {
    Ok(token_dir()?.join("person-token"))
}

/// Which of the two tokens authenticated a request (decision 109). Core is
/// unattested today, so nothing is refused by scope: it is recorded, for a
/// later handler to stamp onto a note, an adoption or a publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Agent,
    Person,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Agent => "agent",
            Scope::Person => "person",
        }
    }
}

/// The routes an attested (`--service`) Core takes only from the person's token (decision
/// 132): which board, probe, instrument or signal is which is the person's act, and the
/// agent only proposes it. A development Core serves them to either token.
pub const PERSON_ROUTES: &[(&str, &str)] = &[
    ("POST", "/probes/enroll"),
    ("DELETE", "/probes/enrolled/{role}"),
    ("PUT", "/probes/enrolled/{role}/board"),
    ("DELETE", "/probes/by-serial/{serial}"),
    ("POST", "/dev-bench/link"),
    ("POST", "/signals"),
    ("DELETE", "/signals/{name}"),
    ("PUT", "/instruments"),
    ("DELETE", "/instruments/{name}"),
    ("PUT", "/bootload/ports"),
    ("DELETE", "/bootload/ports"),
];

/// The routes only the person's token takes, on **every** Core, a development one included
/// (decision 133): a confirmation card's data with its nonce, and the confirmation itself.
/// Stricter than [`PERSON_ROUTES`], which a development Core serves to either token: a
/// confirmation an agent could make is no confirmation.
pub const CONFIRMATION_ROUTES: &[(&str, &str)] = &[
    ("GET", "/confirmations/{hash}/card"),
    ("POST", "/confirmations"),
];

/// The person's statement of where the agent runs, and the card that carries its nonce: the
/// person's act on every Core (decision 165). An agent's word that it is contained is no statement.
pub const STATEMENT_ROUTES: &[(&str, &str)] = &[("GET", "/statement/card"), ("PUT", "/statement")];

/// The `403` body of a [`STATEMENT_ROUTES`] refusal.
pub const STATEMENT_REFUSAL: &str = "the statement of where the agent runs is the person's act on every Core: state it in embarch-ui, or with the CLI under the person's token (EMBARCH_PERSON_TOKEN); the agent's token may read GET /statement, never obtain the card's nonce or change it";

/// Whether `method` on the registered path pattern `path` is in [`STATEMENT_ROUTES`].
pub fn is_statement_route(method: &str, path: &str) -> bool {
    STATEMENT_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// The go that starts a prepared Test run: the person's act on every Core, for the same reason as
/// a confirmation (decision 135).
pub const GO_ROUTES: &[(&str, &str)] = &[("POST", "/test-runs/{run_id}/go")];

/// The declarations only the person makes, on every Core (decision 147): the serial and board
/// revision of a unit, and the person's own name. An agent's serial or name would be the agent's
/// word for who ran the test.
pub const DECLARATION_ROUTES: &[(&str, &str)] = &[("PUT", "/units/{unit_key}"), ("PUT", "/person")];

/// The `403` body of a [`DECLARATION_ROUTES`] refusal.
pub const DECLARATION_REFUSAL: &str = "a unit's serial and the person's name are the person's to declare, on every Core: declare it in embarch-ui, or with the CLI under the person's token (EMBARCH_PERSON_TOKEN); the agent's token may read them, never set them";

/// Whether `method` on the registered path pattern `path` is in [`DECLARATION_ROUTES`].
pub fn is_declaration_route(method: &str, path: &str) -> bool {
    DECLARATION_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// The call log's quota, which only the person sets, on every Core (decision 161): an agent that
/// could raise it would raise it to keep filling the store.
pub const QUOTA_ROUTES: &[(&str, &str)] = &[("PUT", "/call-log/quota")];

/// The `403` body of a [`QUOTA_ROUTES`] refusal.
pub const QUOTA_REFUSAL: &str = "the call log's quota is the person's to set, on every Core: raise it with the CLI under the person's token (EMBARCH_PERSON_TOKEN) or free the store; the agent's token may read the size and the quota in GET /call-log, never set it";

/// Whether `method` on the registered path pattern `path` is in [`QUOTA_ROUTES`].
pub fn is_quota_route(method: &str, path: &str) -> bool {
    QUOTA_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// The `403` body of a [`GO_ROUTES`] refusal.
pub const GO_REFUSAL: &str = "the go is the person's act on every Core: start the run from embarch-ui, or with the CLI under the person's token (EMBARCH_PERSON_TOKEN); the agent's token may prepare a run and read its card, never go";

/// Whether `method` on the registered path pattern `path` is in [`GO_ROUTES`].
pub fn is_go_route(method: &str, path: &str) -> bool {
    GO_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// The `403` body of a [`CONFIRMATION_ROUTES`] refusal.
pub const CONFIRMATION_REFUSAL: &str = "a confirmation is the person's act on every Core: confirm it in embarch-ui, or with the CLI under the person's token (EMBARCH_PERSON_TOKEN); the agent's token may list what waits and propose a definition, never obtain a card's nonce or confirm";

/// Whether `method` on the registered path pattern `path` is in [`CONFIRMATION_ROUTES`].
pub fn is_confirmation_route(method: &str, path: &str) -> bool {
    CONFIRMATION_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// The `403` body: names where the person acts.
pub const PERSON_REFUSAL: &str = "this route is the person's on an attested Core: declare it in embarch-ui, or with the CLI under the person's token (EMBARCH_PERSON_TOKEN); the agent's token may only propose it";

/// Whether `method` on the registered path pattern `path` is in [`PERSON_ROUTES`].
pub fn is_person_route(method: &str, path: &str) -> bool {
    PERSON_ROUTES.iter().any(|(m, p)| *m == method && *p == path)
}

/// A handler takes `scope: Scope` to read what `auth_middleware` recorded.
/// A request that reached a handler has been authenticated, so the extension
/// is always present; its absence is a router wired without the middleware.
impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Scope {
    type Rejection = (axum::http::StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        parts.extensions.get::<Scope>().copied().ok_or((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "request carries no scope: auth_middleware did not run",
        ))
    }
}

/// The two tokens Core authenticates with.
#[derive(Clone, Debug)]
pub struct Tokens {
    pub agent: String,
    pub person: String,
}

impl Tokens {
    /// The scope a bearer value matches, or `None`. The agent is checked
    /// first; `resolve_tokens` refuses two equal tokens, so the order never
    /// decides a real request.
    pub fn scope_of(&self, bearer: &str) -> Option<Scope> {
        if bearer == self.agent {
            Some(Scope::Agent)
        } else if bearer == self.person {
            Some(Scope::Person)
        } else {
            None
        }
    }
}

/// Resolves both tokens. The agent's: `EMBARCH_TOKEN` if set (file left
/// untouched), else the machine-wide file, generated on first use. The
/// person's: `EMBARCH_PERSON_TOKEN` if set, else its own file beside the
/// agent's, generated on first use with the same permissions. Equal tokens
/// are refused, since a scope that cannot be told apart is no scope.
pub fn resolve_tokens() -> Result<Tokens> {
    let agent = match std::env::var("EMBARCH_TOKEN") {
        Ok(t) => t,
        Err(_) => resolve_token_at_path(&token_file_path()?)?,
    };
    let person = match std::env::var("EMBARCH_PERSON_TOKEN") {
        Ok(t) => t,
        Err(_) => resolve_token_at_path(&person_token_file_path()?)?,
    };
    anyhow::ensure!(
        agent != person,
        "the agent and person tokens are equal; a request's scope could not be told apart"
    );
    Ok(Tokens { agent, person })
}

fn resolve_token_at_path(path: &Path) -> Result<String> {
    if path.exists() {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read token file at {}", path.display()))?;
        let token = contents.trim().to_string();
        tracing::info!(path = %path.display(), "reusing existing machine-wide token");
        // A file created before this grant existed (EMB-563) gets it now.
        #[cfg(windows)]
        grant_interactive_read(path);
        return Ok(token);
    }

    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    std::fs::write(path, &token)
        .with_context(|| format!("failed to write token file at {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to chmod 600 token file at {}", path.display()))?;
    }

    #[cfg(windows)]
    {
        restrict_token_file_permissions(path)?;
        grant_interactive_read(path);
    }

    tracing::info!(path = %path.display(), "generated new machine-wide token");
    Ok(token)
}

/// Restricts the newly-created token file's ACL to the account that created
/// it plus `Administrators`/`SYSTEM`, since `%ProgramData%` is more
/// permissive by default than a user-profile directory. Only called on the
/// freshly-generated-file path — an existing file's ACL was already set when
/// it was created.
///
/// Shells out to `icacls` rather than pulling in a crate: `windows-acl`
/// (the main crate candidate) is a thin, infrequently-updated wrapper around
/// `SetNamedSecurityInfoW` with a narrow user base, which is a worse bet for
/// a security-relevant, currently-untestable-on-this-machine operation than
/// well-documented, stable OS tooling.
///
/// Grants are by SID (`*S-...`), not by account/group name. Granting by the
/// bare `%USERNAME%` string was tried first and found broken on a real
/// machine whose hostname equals the username (`gabriel\gabriel`): `icacls`
/// resolved the bare name to an unrelated/unresolvable principal instead of
/// the actual account, silently locking Core out of the token file it had
/// just created (confirmed by a same-session restart failing to re-read the
/// file `icacls` claimed to have just granted it access to). `SYSTEM` and
/// `Administrators` are passed as their well-known constant SIDs for the
/// same reason — no name resolution left for any of the three principals to
/// get wrong.
#[cfg(windows)]
pub(crate) fn restrict_token_file_permissions(path: &Path) -> Result<()> {
    const SID_SYSTEM: &str = "S-1-5-18";
    const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

    let user_sid = current_user_sid()?;
    let path_str = path
        .to_str()
        .context("token file path is not valid UTF-8")?;

    let status = std::process::Command::new("icacls")
        .arg(path_str)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("*{user_sid}:F"))
        .arg("/grant:r")
        .arg(format!("*{SID_SYSTEM}:F"))
        .arg("/grant:r")
        .arg(format!("*{SID_ADMINISTRATORS}:F"))
        .status()
        .context("failed to invoke icacls")?;

    if !status.success() {
        anyhow::bail!("icacls exited with status {status}");
    }

    Ok(())
}

/// Windows' well-known INTERACTIVE group: every account logged on at the
/// machine, the engineer's included. A Core running as a `LocalSystem`
/// service creates its token files as SYSTEM, which
/// [`restrict_token_file_permissions`] then grants only SYSTEM and
/// Administrators, so the engineer's account could read neither token and
/// embarch-api and embarch-ui, which read the pair, could not start
/// (EMB-563, 2026-11-25). Granted by SID for the same reason as the others.
#[cfg_attr(not(windows), allow(dead_code))]
const SID_INTERACTIVE: &str = "S-1-5-4";

/// `icacls` arguments that add read access for [`SID_INTERACTIVE`] to `path`,
/// leaving every other entry as it is (`/grant`, not `/grant:r`).
#[cfg_attr(not(windows), allow(dead_code))]
fn interactive_read_args(path: &str) -> [String; 3] {
    [path.to_string(), "/grant".to_string(), format!("*{SID_INTERACTIVE}:R")]
}

/// Lets the accounts logged on at the machine read a token file. Run on
/// every start, so a file made before this grant existed gets it too. A
/// failure is logged, not fatal: Core itself still reads the file, and an
/// account that cannot change this file's ACL (a development Core run as the
/// engineer over a file SYSTEM made) is told why its clients cannot.
#[cfg(windows)]
fn grant_interactive_read(path: &Path) {
    let Some(path_str) = path.to_str() else {
        tracing::warn!(path = %path.display(), "token file path is not valid UTF-8; INTERACTIVE read not granted");
        return;
    };
    match std::process::Command::new("icacls").args(interactive_read_args(path_str)).output() {
        Ok(out) if out.status.success() => {
            tracing::info!(path = %path.display(), "token file readable by the interactive accounts");
        }
        Ok(out) => tracing::warn!(
            path = %path.display(),
            status = %out.status,
            stderr = %String::from_utf8_lossy(&out.stderr).trim(),
            "icacls could not grant INTERACTIVE read on the token file; embarch-api and embarch-ui may not read it"
        ),
        Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to invoke icacls for INTERACTIVE read"),
    }
}

/// Resolves the SID of the account running this process via `whoami /user`,
/// rather than trusting `%USERNAME%` to resolve unambiguously through
/// `icacls`'s own name lookup (see `restrict_token_file_permissions`'s doc
/// comment for why that broke). CSV output (`/fo csv /nh`) is parsed instead
/// of the default table so field order is stable regardless of the system's
/// display language.
#[cfg(windows)]
fn current_user_sid() -> Result<String> {
    let output = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .context("failed to invoke whoami /user")?;

    if !output.status.success() {
        anyhow::bail!("whoami /user exited with status {}", output.status);
    }

    let stdout =
        String::from_utf8(output.stdout).context("whoami /user output was not valid UTF-8")?;
    stdout
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim_matches('"').trim().to_string())
        .filter(|s| !s.is_empty())
        .context("could not parse SID from whoami /user output")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_read_adds_one_read_entry_by_sid() {
        // `/grant`, not `/grant:r`: the creator, SYSTEM and Administrators
        // entries restrict_token_file_permissions wrote must stay.
        assert_eq!(
            interactive_read_args(r"C:\ProgramData\embarch\person-token"),
            [r"C:\ProgramData\embarch\person-token".to_string(), "/grant".to_string(), "*S-1-5-4:R".to_string()]
        );
    }

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("embarch-token-store-test-{name}-{}", std::process::id()))
    }

    #[test]
    fn the_layouts_place_every_path_as_decision_134_says() {
        let data = PathBuf::from("/data");
        let dev = StoreLayout::Development(PathBuf::from("/dev-store"));

        assert_eq!(StoreLayout::Legacy.store_in(data.clone()), data);
        assert_eq!(StoreLayout::Legacy.tokens_in(data.clone()), data);
        assert_eq!(StoreLayout::Service.store_in(data.clone()), data.join("store"));
        assert_eq!(StoreLayout::Service.tokens_in(data.clone()), data, "the service keeps its tokens in the data dir");
        assert_eq!(dev.store_in(data.clone()), PathBuf::from("/dev-store"));
        assert_eq!(dev.tokens_in(data.clone()), PathBuf::from("/dev-store"));
        assert_eq!(StoreLayout::Legacy.logs_in(data.clone()), data.join("logs"));
        assert_eq!(StoreLayout::Service.logs_in(data.clone()), data.join("logs"));
        assert_eq!(dev.logs_in(data), PathBuf::from("/dev-store/logs"), "a --store Core logs inside its store");

        assert_eq!(StoreLayout::Service.mode(), "service");
        assert_eq!(dev.mode(), "development");
        assert_eq!(StoreLayout::Legacy.mode(), "development");
    }

    #[test]
    fn a_missing_service_store_is_refused_naming_the_elevated_install() {
        let dir = temp_path("no-store");
        let _ = std::fs::remove_dir_all(&dir);
        let err = require_store(&dir.join("store")).unwrap_err().to_string();
        assert!(err.contains("elevated install"), "got: {err}");
        assert!(!dir.exists(), "refusing must not create anything");
        std::fs::create_dir_all(dir.join("store")).unwrap();
        require_store(&dir.join("store")).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn this_process_is_legacy_until_a_layout_is_chosen() {
        assert_eq!(layout(), &StoreLayout::Legacy);
        assert_eq!(store_dir().unwrap(), embarch_topology::local_machine_data_dir().unwrap());
        assert_eq!(results_root().unwrap(), embarch_topology::local_machine_data_dir().unwrap().join("study_results"));
        assert_eq!(log_dir().unwrap(), embarch_topology::local_machine_data_dir().unwrap().join("logs"));
        assert_eq!(mode(), "development");
    }

    #[test]
    fn generates_and_reuses_token() {
        let dir = temp_path("generates-and-reuses");
        let path = dir.join("token");
        let _ = std::fs::remove_dir_all(&dir);

        let generated = resolve_token_at_path(&path).expect("should generate a new token");
        assert_eq!(generated.len(), 64, "32 random bytes hex-encoded is 64 chars");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reused = resolve_token_at_path(&path).expect("should reuse the existing token");
        assert_eq!(generated, reused);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn two_files_hold_two_distinct_tokens_and_a_restart_reuses_both() {
        let dir = temp_path("pair");
        let _ = std::fs::remove_dir_all(&dir);
        let agent_path = dir.join("token");
        let person_path = dir.join("person-token");

        let a = resolve_token_at_path(&agent_path).unwrap();
        let p = resolve_token_at_path(&person_path).unwrap();
        assert_ne!(a, p);
        assert!(agent_path.exists() && person_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&person_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert_eq!(resolve_token_at_path(&agent_path).unwrap(), a);
        assert_eq!(resolve_token_at_path(&person_path).unwrap(), p);

        let t = Tokens { agent: a.clone(), person: p.clone() };
        assert_eq!(t.scope_of(&a), Some(Scope::Agent));
        assert_eq!(t.scope_of(&p), Some(Scope::Person));
        assert_eq!(t.scope_of("other"), None);

        std::fs::remove_dir_all(&dir).ok();
    }
}
