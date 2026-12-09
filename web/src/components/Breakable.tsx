import { Fragment } from "react";

/**
 * Long indicators (URLs, hashes, paths, FQDNs) may wrap only after separators such as
 * "." "/" ":" "\" "@" "?" "=", so "shop.example.com" never splits as "shop.example.c|om".
 * Hashes have no separators and fall back to breaking anywhere.
 */
export function Breakable({ text }: { text: string }) {
  const parts = text.split(/(?<=[./:\@?=&_-])/);
  return (
    <span className={parts.length === 1 ? "[overflow-wrap:anywhere]" : undefined}>
      {parts.map((p, i) => (
        <Fragment key={i}>
          {p}
          {i < parts.length - 1 && <wbr />}
        </Fragment>
      ))}
    </span>
  );
}
