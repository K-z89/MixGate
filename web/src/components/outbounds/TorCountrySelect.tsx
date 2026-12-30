import { useMemo } from 'react';
import { useI18n } from '../../i18n/I18nContext';
import { Combobox, type SelectOption } from '../ui/Select';
import { flagEmoji } from './providerMeta';
import { TOR_COUNTRIES } from './torCountries';

interface TorCountrySelectProps {
  value: string;
  onChange: (value: string) => void;
}

export function TorCountrySelect({ value, onChange }: TorCountrySelectProps) {
  const { t, lang } = useI18n();
  const options = useMemo<SelectOption[]>(() => {
    const countries = [...TOR_COUNTRIES].sort((a, b) =>
      (lang === 'fa' ? a.fa : a.en).localeCompare(lang === 'fa' ? b.fa : b.en, lang),
    );
    return [
      { value: '', label: `🌐 ${t.outbounds.torAnyCountry}` },
      ...countries.map((country) => ({
        value: country.code,
        label: `${flagEmoji(country.code)} ${lang === 'fa' ? country.fa : country.en}`,
        description: `${country.code} · ${lang === 'fa' ? country.en : country.fa}`,
      })),
    ];
  }, [lang, t.outbounds.torAnyCountry]);

  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-inkSecondary">
        {t.outbounds.torExitCountry}
      </label>
      <Combobox
        value={value}
        onChange={onChange}
        options={options}
        allowCustom={false}
        placeholder={t.outbounds.torSearchCountry}
      />
      <p
        className={
          value
            ? 'mt-1 text-[11px] leading-relaxed text-warn'
            : 'mt-1 text-[11px] leading-relaxed text-inkMuted'
        }
      >
        {value ? t.outbounds.torExitCountryWarning : t.outbounds.torExitCountryHint}
      </p>
    </div>
  );
}
