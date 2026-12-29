import { encode } from "uqr";

export function QrCode({ value, size = 168 }: { value: string; size?: number }) {
  if (!value) return null;
  const qr = encode(value, { border: 2 });
  const dim = qr.size;
  let path = "";
  for (let y = 0; y < dim; y += 1) {
    const row = qr.data[y];
    for (let x = 0; x < dim; x += 1) {
      if (row[x]) {
        path += `M${x},${y}h1v1h-1z`;
      }
    }
  }
  return (
    <div class="qr-box">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${dim} ${dim}`}
        shape-rendering="crispEdges"
        aria-label="QR-код"
      >
        <rect width={dim} height={dim} fill="#FFFFFF" />
        <path d={path} fill="#141517" />
      </svg>
    </div>
  );
}
