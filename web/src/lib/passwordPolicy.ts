// What a new password must be like, as set by the administrator. The server checks it again
// (and also refuses weak passwords); this lets the forms say what is missing as you type.

import { useEffect, useState } from 'react';
import { get } from './api';
import { t } from '../i18n';

export interface PasswordPolicy {
  min_length: number;
  lowercase: boolean;
  uppercase: boolean;
  digit: boolean;
  symbol: boolean;
}

export const DEFAULT_POLICY: PasswordPolicy = { min_length: 10, lowercase: false, uppercase: false, digit: false, symbol: false };

let loaded: PasswordPolicy | null = null;

/** The policy of this server; the default until it has loaded. */
export function usePasswordPolicy(): PasswordPolicy {
  const [policy, setPolicy] = useState(loaded ?? DEFAULT_POLICY);
  useEffect(() => {
    let live = true;
    get<PasswordPolicy>('/api/me/password-policy')
      .then((found) => {
        loaded = found;
        if (live) setPolicy(found);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  return policy;
}

/** What is wrong with `password` under `policy`, or an empty string. */
export function passwordProblem(password: string, policy: PasswordPolicy): string {
  if ([...password].length < policy.min_length) return t('Use at least {{length}} characters', { length: policy.min_length });
  if (policy.lowercase && !/\p{Ll}/u.test(password)) return t('Add a lowercase letter');
  if (policy.uppercase && !/\p{Lu}/u.test(password)) return t('Add an uppercase letter');
  if (policy.digit && !/\p{N}/u.test(password)) return t('Add a digit');
  if (policy.symbol && !/[^\p{L}\p{N}]/u.test(password)) return t('Add a symbol');
  return '';
}
