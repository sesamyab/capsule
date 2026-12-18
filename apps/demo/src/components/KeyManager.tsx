"use client";

import { useState, useEffect } from "react";
import { useConsole } from "./ConsoleContext";

/**
 * Where @sesamy/capsule keeps DCA v1 period keys in localStorage: one entry per
 * access group, named `dca.periodKeys.<origin>|<accessGroup>`. Read here for
 * display only; a real site never needs to.
 */
const PERIOD_KEY_PREFIX = "dca.periodKeys.";

interface StoredGroup {
  storageKey: string;
  accessGroup: string;
}

function readStoredGroups(): StoredGroup[] {
  return Object.keys(localStorage)
    .filter((key) => key.startsWith(PERIOD_KEY_PREFIX))
    .map((storageKey) => ({
      storageKey,
      accessGroup: storageKey.slice(storageKey.indexOf("|") + 1),
    }));
}

export function KeyManager() {
  const { log } = useConsole();
  const [groups, setGroups] = useState<StoredGroup[]>([]);

  useEffect(() => {
    const refresh = () => setGroups(readStoredGroups());
    refresh();
    const interval = setInterval(refresh, 1000);
    return () => clearInterval(interval);
  }, []);

  const remove = (removed: StoredGroup[]) => {
    for (const { storageKey, accessGroup } of removed) {
      localStorage.removeItem(storageKey);
      log(`Removed stored period keys for ${accessGroup}`, "key");
    }
    setGroups(readStoredGroups());
  };

  if (groups.length === 0) {
    return (
      <div className="key-manager">
        <div className="key-manager-empty">
          <span className="key-icon">🔑</span>
          <span>No keys stored</span>
        </div>
      </div>
    );
  }

  return (
    <div className="key-manager">
      <div className="key-manager-label">Stored Keys:</div>
      <div className="key-tags">
        {groups.map((group) => (
          <div key={group.storageKey} className="key-tag dek-shared">
            <span className="key-tag-icon">🔑</span>
            <span className="key-tag-label">{group.accessGroup} period keys</span>
            <button
              className="key-tag-remove"
              onClick={() => remove([group])}
              title={`Remove ${group.accessGroup} period keys`}
            >
              ×
            </button>
          </div>
        ))}
      </div>
      <button className="key-clear-all" onClick={() => remove(groups)}>
        Clear All
      </button>
    </div>
  );
}
