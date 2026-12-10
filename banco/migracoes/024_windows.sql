-- Contas locais do Windows. O servidor RDP do catálogo ganha a porta do WinRM (HTTPS, em geral 5986): com ela, o Den
-- troca a senha da conta pela própria conta e descobre as contas privilegiadas da máquina. Sem ela, a senha do RDP
-- continua no cofre com troca manual, como antes.
ALTER TABLE recursos ADD COLUMN alvo_porta_winrm integer CHECK (alvo_porta_winrm BETWEEN 1 AND 65535);
ALTER TABLE recursos ADD CONSTRAINT winrm_so_no_rdp CHECK (alvo_porta_winrm IS NULL OR alvo_protocolo = 'rdp');
-- Quem o Den troca sozinho, num lugar só: SSH, bancos, AD e o Windows com WinRM.
ALTER TABLE recursos ADD COLUMN rotaciona boolean GENERATED ALWAYS AS (
  alvo_protocolo IN ('ssh', 'postgres', 'mysql', 'ad') OR (alvo_protocolo = 'rdp' AND alvo_porta_winrm IS NOT NULL)) STORED;
