import type { CertificateSANs } from '../../api/types';

export function sanValues(sans: CertificateSANs): string[] {
  return [
    ...(sans.dns_names ?? []),
    ...(sans.ip_addresses ?? []),
    ...(sans.email_addresses ?? []),
    ...(sans.uris ?? []),
  ];
}

export function sanSummary(sans: CertificateSANs): string {
  const values = sanValues(sans);
  return values.length > 0 ? values.join('、') : '无';
}

export function SanValues({ values }: { values: string[] }) {
  if (!values || values.length === 0) return <span className="muted">无</span>;
  return (
    <div>
      {values.map((value) => (
        <div className="mono micro" key={value}>{value}</div>
      ))}
    </div>
  );
}
