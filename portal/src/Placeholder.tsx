// SPDX-License-Identifier: AGPL-3.0-or-later
/** Stand-in until the app shell lands (portal spec, section 12, step 6). */
import { useQuery } from "@tanstack/react-query";

import mark from "../../assets/brand/lykoi-mark-dark.svg?url";
import { api, unwrap } from "./api/client";
import styles from "./Placeholder.module.css";

export function Placeholder() {
  const health = useQuery({
    queryKey: ["health"],
    queryFn: async () => unwrap(await api.GET("/health")),
  });
  let status = "Checking the API…";
  if (health.isSuccess) {
    status = "The API is up.";
  } else if (health.isError) {
    status = "The API cannot be reached.";
  }
  return (
    <main className={styles.page}>
      <img src={mark} alt="" width={64} height={64} />
      <h1>lykoi</h1>
      <p>The portal is being built.</p>
      <p role="status" className={styles.status}>
        {status}
      </p>
    </main>
  );
}
