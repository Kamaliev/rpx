import { useLiveResource } from "../api";
import { Card, Cards, Err, Head } from "../ui";

export default function FakeIp() {
  const s = useLiveResource("/fake-ip", 3000);
  return (
    <>
      <Head title="Fake-IP" hint="DNS-assigned address pool used to identify domains." />
      <Err text={s.error} />
      {s.data &&
        (s.data.enabled ? (
          <Cards>
            <Card label="Entries" value={s.data.entries} />
            <Card label="Active sessions" value={s.data.active_sessions} />
            <Card label="Pool exhausted" value={s.data.exhausted} />
            <Card label="Quota rejected" value={s.data.quota_rejected} />
          </Cards>
        ) : (
          <p className="muted">Fake-IP DNS is not enabled.</p>
        ))}
    </>
  );
}
