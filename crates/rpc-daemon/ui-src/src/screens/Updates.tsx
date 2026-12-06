import { bytes } from "../api";
import { useLive } from "../live";
import { Badge, Err, Head } from "../ui";

export default function Updates() {
  const { update: status, updateError } = useLive();
  const github = status?.github;
  const release = github?.available;
  return (
    <>
      <Head title="Updates" />
      <Err text={updateError} />
      {status && (
        <dl className="panel kv">
          <dt>Running version</dt><dd><b>{status.version}</b></dd>
          <dt>GitHub Releases</dt>
          <dd>
            {release ? <a href={release.url}><Badge tone="good">{release.tag} available</Badge></a>
              : github?.checking ? "Checking…"
              : github?.error ? "Check failed"
              : github ? "Up to date"
              : "Release source not configured"}
          </dd>
          {github?.checked_at && <><dt>Last checked</dt><dd>{new Date(github.checked_at * 1000).toLocaleString()}</dd></>}
          <dt>Binary</dt><dd><code>{status.binary ?? "unknown"}</code></dd>
          <dt>Rollback binary</dt>
          <dd>{status.previous_available && status.previous_size !== null
            ? <Badge tone="good">available · {bytes(status.previous_size)}</Badge>
            : <Badge>none</Badge>}</dd>
        </dl>
      )}
      <Err text={github?.error ?? null} />
      {release?.package && release.signature && (
        <>
          <h3>Install on Entware</h3>
          <p>Run <code>rpx upgrade</code> on the router to verify the signature and install the package.</p>
          <p><a href={release.package}>Download IPK</a> · <a href={release.signature}>Signature</a></p>
        </>
      )}
    </>
  );
}
