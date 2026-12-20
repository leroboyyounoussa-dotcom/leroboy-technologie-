
-- =========================================
-- LERO BOY TECHNOLOGIE
-- Base de données des utilisateurs
-- =========================================

create extension if not exists pgcrypto;

create table if not exists public.users (
    id uuid primary key default gen_random_uuid(),
    full_name text not null,
    email text not null unique,
    phone text not null,
    city text not null,

    password_hash text not null,
    pin_hash text not null,

    email_verified boolean not null default false,

    otp_hash text,
    otp_expires_at timestamptz,
    otp_attempts integer not null default 0,

    created_at timestamptz not null default now()
);

-- Protection de la table
alter table public.users enable row level security;

-- Aucune lecture ou écriture publique autorisée.
-- Le serveur utilisera une clé privée conservée dans Vercel.
-- Ne jamais mettre cette clé dans index.html.
