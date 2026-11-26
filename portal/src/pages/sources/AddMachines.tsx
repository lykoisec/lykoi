// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Commands that install a tool's agent on a machine and enrol it (ADR 0020), for
 * people who may change sources. They hold the enrolment password, so they are
 * fetched only when asked for, and hidden again on request.
 */
import { useQuery } from "@tanstack/react-query";
import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

import { api, unwrap } from "../../api/client";
import { LoadError, Loading } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { Segmented } from "../../components/Filters";
import styles from "./AddMachines.module.css";

export function AddMachines({ sourceId, tool }: { sourceId: string; tool: string }) {
  const [shown, setShown] = useState(false);
  const [platform, setPlatform] = useState("0");
  const [copied, setCopied] = useState(false);
  const enrolment = useQuery({
    queryKey: ["sources", sourceId, "enrolment"],
    queryFn: async () =>
      unwrap(
        await api.GET("/v1/sources/{source_id}/enrolment", {
          params: { path: { source_id: sourceId } },
        }),
      ),
    enabled: shown,
    // The password should not linger in memory once hidden.
    gcTime: 0,
    staleTime: 0,
  });
  useEffect(() => {
    if (!copied) return undefined;
    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);

  if (!shown) {
    return (
      <div className={styles.intro}>
        <p className={styles.muted}>
          Install the {tool} agent on a machine and it appears here after the next collection. The
          commands include the enrolment password.
        </p>
        <Button onPress={() => setShown(true)}>Show the commands</Button>
      </div>
    );
  }
  if (enrolment.isPending) return <Loading label="Loading the commands" rows={3} />;
  if (enrolment.isError) {
    return (
      <LoadError
        what="the commands"
        error={enrolment.error}
        onRetry={() => void enrolment.refetch()}
      />
    );
  }
  const { commands, notes } = enrolment.data;
  const chosen = commands[Number(platform)] ?? commands[0];
  return (
    <div className={styles.body}>
      {commands.length > 0 && chosen && (
        <>
          <Segmented
            label="Platform"
            value={platform}
            onChange={setPlatform}
            options={commands.map((c, i) => ({ id: String(i), label: c.platform }))}
          />
          <div className={styles.command}>
            <pre aria-label={`Commands for ${chosen.platform}`}>
              <code>{chosen.command}</code>
            </pre>
            <Button
              onPress={() => {
                void navigator.clipboard.writeText(chosen.command).then(() => setCopied(true));
              }}
            >
              {copied ? (
                <Check size={16} strokeWidth={1.5} />
              ) : (
                <Copy size={16} strokeWidth={1.5} />
              )}
              {copied ? "Copied" : "Copy"}
            </Button>
            <span role="status" className="visually-hidden">
              {copied ? "Copied" : ""}
            </span>
          </div>
          <p className={styles.muted}>
            {chosen.language === "powershell"
              ? "Paste it into PowerShell run as administrator."
              : "Paste it into a terminal on the machine. It asks for sudo."}
          </p>
        </>
      )}
      {notes.length > 0 && (
        <ul className={styles.notes}>
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      <div>
        <Button onPress={() => setShown(false)}>Hide the commands</Button>
      </div>
    </div>
  );
}
