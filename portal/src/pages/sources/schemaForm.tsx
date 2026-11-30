// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * Forms built from a connector's JSON Schema (gap G12), so a new connector needs no
 * portal code. Required fields come first; optional ones sit under "More settings".
 */
import { ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import {
  Button as AriaButton,
  Disclosure,
  DisclosureGroupStateContext,
  DisclosurePanel,
  Heading,
} from "react-aria-components";

import { Checkbox, TextField } from "../../components/Fields";
import styles from "./Sources.module.css";

type Json = Record<string, unknown>;

export interface FieldSpec {
  name: string;
  title: string;
  description?: string;
  type: "string" | "integer" | "boolean" | "list" | "secret";
  required: boolean;
  /** The schema accepts null: leaving it empty is a valid answer. */
  nullable: boolean;
  default?: unknown;
  format?: string;
}

/** Flatten a pydantic JSON Schema into fields the form understands. */
export function fieldsOf(schema: Json | undefined, secret = false): FieldSpec[] {
  const properties = (schema?.properties ?? {}) as Record<string, Json>;
  const required = new Set((schema?.required ?? []) as string[]);
  return Object.entries(properties).map(([name, property]) => {
    // Optional fields are anyOf [T, null] in pydantic's schema.
    const variants = (property.anyOf as Json[] | undefined) ?? [property];
    const main = variants.find((v) => v.type && v.type !== "null") ?? property;
    let type: FieldSpec["type"] = "string";
    if (secret || main.format === "password") type = "secret";
    else if (main.type === "boolean") type = "boolean";
    else if (main.type === "integer") type = "integer";
    else if (main.type === "array") type = "list";
    return {
      name,
      title: String(property.title ?? name),
      description: property.description as string | undefined,
      type,
      required: required.has(name),
      nullable: variants.some((v) => v.type === "null"),
      default: property.default,
      format: main.format as string | undefined,
    };
  });
}

/** Text the form shows for a stored value. */
export function display(field: FieldSpec, value: unknown): string {
  if (value === undefined || value === null) return "";
  if (Array.isArray(value)) return value.join(", ");
  return String(value);
}

/** The value to send for what was typed; undefined leaves it to the default. */
export function parse(field: FieldSpec, text: string | boolean): unknown {
  if (field.type === "boolean") return text;
  const trimmed = String(text).trim();
  if (!trimmed) return undefined;
  if (field.type === "integer") return Number(trimmed);
  if (field.type === "list")
    return trimmed
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
  return trimmed;
}

export interface SchemaFieldsProps {
  fields: FieldSpec[];
  values: Record<string, string | boolean>;
  onChange: (name: string, value: string | boolean) => void;
  errors?: Record<string, string>;
  /** Secrets already stored for this source: shown as "Set", never their value. */
  secretsStored?: boolean;
  /** Shown after the main fields and before "More settings" (credentials). */
  beforeMore?: ReactNode;
  /** Show every field, none under "More settings". */
  allInView?: boolean;
  /** More fields for the same "More settings", from another schema (optional credentials). */
  moreExtra?: ReactNode;
}

/** Fields shown at once, and those that wait under "More settings". */
export function splitFields(fields: FieldSpec[], allInView = false): [FieldSpec[], FieldSpec[]] {
  // Required fields and switches stay in view.
  const inView = (f: FieldSpec) => allInView || f.required || f.type === "boolean";
  return [fields.filter(inView), fields.filter((f) => !inView(f))];
}

function Field({
  field,
  values,
  onChange,
  errors,
  secretsStored,
}: SchemaFieldsProps & { field: FieldSpec }) {
  const value = values[field.name];
  if (field.type === "boolean") {
    return (
      <Checkbox
        isSelected={typeof value === "boolean" ? value : field.default === true}
        onChange={(selected) => onChange(field.name, selected)}
      >
        {field.title}
      </Checkbox>
    );
  }
  return (
    <TextField
      label={field.title}
      help={field.description}
      error={errors?.[field.name]}
      value={typeof value === "string" ? value : ""}
      onChange={(text) => onChange(field.name, text)}
      type={field.type === "secret" ? "password" : field.type === "integer" ? "number" : "text"}
      mono={field.type !== "integer"}
      isRequired={field.required && !(field.type === "secret" && secretsStored)}
      secretSet={field.type === "secret" && secretsStored && !value}
      placeholder={
        field.default !== undefined && field.default !== null
          ? `Default: ${display(field, field.default)}`
          : undefined
      }
    />
  );
}

export function SchemaFields(props: SchemaFieldsProps) {
  const [main, optional] = splitFields(props.fields, props.allInView);
  return (
    <>
      {main.map((field) => (
        <Field key={field.name} {...props} field={field} />
      ))}
      {props.beforeMore}
      {(optional.length > 0 || props.moreExtra) && (
        // Inside setup's accordion, "More settings" is its own disclosure: without this it
        // joins the accordion's one-open-row group, and opening it closes the source.
        <DisclosureGroupStateContext.Provider value={null}>
          <Disclosure className={styles.more}>
            <Heading level={3} className={styles.moreHeading}>
              <AriaButton slot="trigger" className={styles.moreTrigger}>
                <ChevronDown aria-hidden size={16} strokeWidth={1.5} className={styles.chevron} />
                More settings
              </AriaButton>
            </Heading>
            <DisclosurePanel className={styles.morePanel}>
              {optional.map((field) => (
                <Field key={field.name} {...props} field={field} />
              ))}
              {props.moreExtra}
            </DisclosurePanel>
          </Disclosure>
        </DisclosureGroupStateContext.Provider>
      )}
    </>
  );
}
