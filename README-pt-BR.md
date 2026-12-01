# harden-server.sh - pt-br - 🇧🇷

**harden-server.sh** é um script em Bash projetado para fortalecer e otimizar o Ubuntu Server 24.04 e versões mais recentes.  
Ele desativa a telemetria, remove serviços desnecessários, configura ferramentas essenciais de segurança, aplica regras de firewall e reforça as configurações de SSH e rede — tudo em um formato modular e amigável.

Este script é destinado a ambientes Ubuntu Server limpos ou levemente configurados.

## Funcionalidades

- Desativa telemetria e serviços de relatórios do Ubuntu  
- Remove pacotes e serviços desnecessários  
- Fortalece a configuração do SSH:  
  - Desativa login root  
  - Desativa autenticação por senha  
- Configura o firewall UFW com padrões sensatos  
- Habilita atualizações automáticas de segurança  
- Instala e configura:  
  - fail2ban para prevenção de intrusões  
  - auditd para auditoria do sistema  
  - Agente Zabbix (opcional)  
- Fortalecimento de rede:  
  - Desativa ping ICMP  
  - Habilita cookies SYN  
  - Desativa IPv6 (opcional)  
  - Ajusta tamanhos de buffer TCP  
- Atualização completa do sistema APT e utilitários de limpeza  

## Instalação

Baixe e dê permissão:

```bash
wget -c https://raw.githubusercontent.com/vitorcruzfaculdade/harden-server.sh/refs/heads/main/harden-server-ptbr.sh
chmod +x harden-server-ptbr.sh
```

OU

Clone o repositório e torne o script executável:

```bash
git clone https://github.com/vitorcruzfaculdade/harden-server.sh.git
cd harden-server.sh
chmod +x harden-server-ptbr.sh
```

## Uso

Execute o script com uma ou mais opções:

```bash
sudo ./harden-server-ptbr.sh [OPÇÕES]
```

### Opções Disponíveis

| Opção              | Descrição                                                          |
| ------------------ | ------------------------------------------------------------------ |
| `--all`            | Executa todas as tarefas principais (atualização, limpeza, fortalecimento, firewall, etc.) |
| `--clean`          | Remove arquivos temporários, dependências quebradas e cache        |
| `--update`         | Atualiza todos os pacotes (APT e Snap)                             |
| `--harden`         | Aplica fortalecimento (remoção de telemetria, SSH, rede, ferramentas, firewall) |
| `--firewall`       | Habilita e configura o firewall UFW                                |
| `--ssh`            | Fortalece as configurações do servidor SSH                         |
| `--auto-updates`   | Habilita atualizações automáticas de segurança com unattended-upgrades |
| `--security-tools` | Instala e configura fail2ban e auditd                              |
| `--network`        | Aplica ajustes de segurança em nível de rede                       |
| `--zabbix`         | Instala e habilita o Agente Zabbix 7.0 LTS                         |
| `--logs`           | Limpa logs antigos do sistema (se implementado)                    |
| `-v`, `--version`  | Mostra a versão do script                                          |
| `-h`, `--help`     | Exibe ajuda e informações de uso                                   |

## Uso Recomendado

Para ambientes Ubuntu Server novos ou não configurados, o seguinte comando aplica todas as ações seguras e recomendadas:

```bash
sudo ./harden-server-ptbr.sh --all
```

Você também pode executar módulos individuais para testes ou personalização.

## Licença

Este projeto está licenciado sob a GNU General Public License v3.0. Consulte o arquivo `LICENSE` para detalhes.

## Autoria

**Vitor Cruz**  
GitHub: [@vitorcruzfaculdade](https://github.com/vitorcruzfaculdade)

## Repositório

[https://github.com/vitorcruzfaculdade/harden-server.sh](https://github.com/vitorcruzfaculdade/harden-server.sh)

## Aviso

Revise o script antes da execução. Ele é destinado a usuários avançados ou administradores familiarizados com sistemas Linux. Use por sua própria conta e risco.

---

> **Nota:** Esta é a versão em Português do Brasil. A versão original em inglês continua disponível no repositório.
