// SPDX-License-Identifier: AGPL-3.0-or-later
/** Create a token, then show it once (portal spec 4.14). Leaving the page forgets it. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Checkbox as AriaCheckbox } from "react-aria-components";
import { useNavigate } from "react-router";

import { api, ApiError, unwrap, type Schemas } from "../../api/client";
import { hasScope, useMe } from "../../app/session";
import { NoPermission } from "../../components/BlockState";
import { Button } from "../../components/Button";
import { InlineAlert } from "../../components/Feedback";
import { RadioCards, TextField } from "../../components/Fields";
import { Segmented } from "../../components/Filters";
import { TechnicalValue } from "../../components/TechnicalValue";
import { formatDate } from "../../lib/format";
import { accessOf, PRESETS, SCOPES } from "./scopes";
import { SettingsTabs } from "./SettingsTabs";
import styles from "./Settings.module.css";

const EXPIRY = [
  { id: "30", label: "30 days" },
  { id: "90", label: "90 days" },
  { id: "365", label: "1 year" },
  { id: "never", label: "Never" },
];

export function CreateToken() {
  const me = useMe().data;
  const navigate = useNavigate();
  const queries = useQueryClient();
  const [name, setName] = useState("");
  const [preset, setPreset] = useState("read");
  const [custom, setCustom] = useState<string[]>([]);
  const [expiry, setExpiry] = useState("90");
  const [created, setCreated] = useState<Schemas["TokenCreated"] | null>(null);

  const scopes =
    preset === "custom" ? custom : (PRESETS.find((p) => p.id === preset)?.scopes ?? []);
  const create = useMutation({
    mutationFn: async () => {
      const expires =
        expiry === "never"
          ? undefined
          : new Date(Date.now() + Number(expiry) * 86_400_000).toISOString();
      return unwrap(
        await api.POST("/v1/tokens", {
          body: { name: name.trim(), kind: "user", scopes, expires_at: expires },
        }),
      );
    },
    onSuccess: (token) => {
      setCreated(token);
      void queries.invalidateQueries({ queryKey: ["tokens"] });
    },
  });

  if (!hasScope(me, "tokens:admin")) {
    return (
      <div className={styles.page}>
        <SettingsTabs />
        <NoPermission what="tokens" scope="tokens:admin" />
      </div>
    );
  }

  if (created) {
    return (
      <div className={`${styles.page} ${styles.narrow}`}>
        <h1>Token created for {created.name}</h1>
        <InlineAlert tone="info" title="Copy it now. This is the only time Lykoi shows it.">
          Lykoi stores only a hash. If it gets lost, revoke it and create another.
        </InlineAlert>
        <div className={styles.secret}>
          <TechnicalValue value={created.token} max={80} />
        </div>
        <dl className={styles.facts}>
          <dt>Access</dt>
          <dd>{accessOf(created.scopes)}</dd>
          <dt>Expires</dt>
          <dd>{created.expires_at ? formatDate(created.expires_at) : "Never"}</dd>
        </dl>
        <div className={styles.actions}>
          <Button
            variant="strong"
            onPress={() => void navigate(`/settings/tokens?created=${created.id}`)}
          >
            Done, back to tokens
          </Button>
        </div>
        <p className={styles.muted}>Leaving this page forgets the token.</p>
      </div>
    );
  }

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    create.mutate();
  };

  return (
    <div className={`${styles.page} ${styles.narrow}`}>
      <SettingsTabs />
      <h1>Create a token</h1>
      <form className={styles.form} onSubmit={submit}>
        {create.isError && (
          <InlineAlert title="Lykoi couldn't create the token">
            {create.error instanceof ApiError
              ? (create.error.problem.detail ?? create.error.message)
              : "The API didn't answer."}
          </InlineAlert>
        )}
        <TextField
          label="Name"
          value={name}
          onChange={setName}
          isRequired
          help="Who or what will use it. It shows in the audit log."
        />
        <RadioCards
          label="Access"
          value={preset}
          onChange={setPreset}
          options={PRESETS.map((p) => ({
            value: p.id,
            label: p.label,
            description: p.description,
          }))}
        />
        <fieldset className={styles.scopes}>
          <legend>Scopes this token gets</legend>
          {SCOPES.map((scope) => (
            <AriaCheckbox
              key={scope.id}
              className={styles.scope}
              isSelected={scopes.includes(scope.id)}
              isDisabled={preset !== "custom"}
              onChange={(on) =>
                setCustom((current) =>
                  on ? [...current, scope.id] : current.filter((s) => s !== scope.id),
                )
              }
            >
              <span className={styles.box} aria-hidden>
                {scopes.includes(scope.id) ? "✓" : ""}
              </span>
              <code>{scope.id}</code>
              <span className={styles.muted}>{scope.does}</span>
            </AriaCheckbox>
          ))}
        </fieldset>
        <div className={styles.field}>
          <span className={styles.label}>Expires</span>
          <Segmented label="Expires" value={expiry} onChange={setExpiry} options={EXPIRY} />
          <span className={styles.muted}>
            Never is possible, but a token that never expires is easy to forget.
          </span>
        </div>
        <div className={styles.actions}>
          <Button
            type="submit"
            variant="primary"
            isDisabled={!name.trim() || scopes.length === 0}
            isWorking={create.isPending}
            workingLabel="Creating"
          >
            Create token
          </Button>
          <Button variant="quiet" onPress={() => void navigate("/settings/tokens")}>
            Cancel
          </Button>
        </div>
      </form>
    </div>
  );
}
