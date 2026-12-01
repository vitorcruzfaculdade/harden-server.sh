#!/bin/bash
#
# harden-server-ptbr.sh
# Fortalecimento básico e desativação de Telemetria do Ubuntu - para Servidores Ubuntu
# Autor: Vitor Cruz
# Licença: GPL v3.0
# Baixado de https://github.com/vitorcruzfaculdade/harden-server.sh
#
# Versão em Português do Brasil (funcionalidade idêntica à versão original)

VERSION="1.0.10-ptbr"
set -e

print_banner() {
  echo ""
  echo "┌──────────────────────────────────────────────────────────────────────────┐"
  echo "│  harden-server-ptbr.sh    v$VERSION                                           |"
  echo "│  Fortalecimento básico / Desativação de Telemetria - Ubuntu Server 24.04    |"
  echo "│  Por Vitor Cruz · Licença: GPL v3.0                                         |"
  echo "│  Baixado de https://github.com/vitorcruzfaculdade/harden-server.sh          |"
  echo "└──────────────────────────────────────────────────────────────────────────┘"
  echo ""
}

confirm() {
  read -rp "$1 [s/N]: " response
  [[ "$response" =~ ^[SsYy]$ ]]
}

disable_telemetry() {
  echo ""
  echo "Desativando telemetria e relatórios em segundo plano..."
  for service in apport whoopsie motd-news.timer; do
    if systemctl list-unit-files | grep -q "${service}"; then
       sudo systemctl disable "$service" --now || true
    fi
  done
  sudo sed -i 's/ENABLED=1/ENABLED=0/' /etc/default/motd-news || true
  sudo sed -i 's/ubuntu\.com/#ubuntu.com/' /etc/update-motd.d/90-updates-available || true

  {
    grep -q "metrics.ubuntu.com" /etc/hosts || echo "127.0.0.1 metrics.ubuntu.com" | sudo tee -a /etc/hosts
    grep -q "popcon.ubuntu.com" /etc/hosts || echo "127.0.0.1 popcon.ubuntu.com" | sudo tee -a /etc/hosts
  } || true

  for pkg in ubuntu-report ubuntu-advantage-tools popularity-contest apport apport-symptoms whoopsie kerneloops kerneloops-applet modemmanager; do
    if dpkg -l | grep -q "^ii\s*$pkg"; then
      sudo apt purge -y "$pkg"
      sudo apt-mark hold "$pkg"
    fi
  done

  echo ""
  echo "Telemetria e relatórios em segundo plano totalmente desativados."
  echo ""
  if confirm "Deseja desativar o Avahi (transmissão zeroconf/Bonjour/SSDP)?"; then
    sudo systemctl disable avahi-daemon.socket avahi-daemon.service --now || true
    echo "Transmissão Avahi desativada."
  fi
}

full_cleanup() {
  echo ""
  echo "Limpando arquivos temporários..."
  echo ""  
  echo "Verificando dependências quebradas..."
  sudo apt-get check
  echo ""
  echo "Corrigindo dependências quebradas (se houver)..."
  sudo apt-get -f install -y
  echo ""
  echo "Limpando pacotes inúteis"
  sudo apt-get --purge autoremove -y
  echo ""
  echo "Limpando cache do apt-get..."
  sudo apt-get autoclean
  sudo apt-get clean
  echo ""
  echo "Limpando arquivos temporários..."
  sudo rm -rf /tmp/*
  rm -rf ~/.cache/*
  echo ""
  echo "Pacotes e arquivos temporários limpos!"
}

update_system() {
  echo ""
  echo "Atualizando pacotes APT..."
  sudo apt update && sudo apt full-upgrade -y
  echo ""
  echo "Pacotes APT atualizados."
  echo ""
  echo "Limpando pacotes não utilizados..."
  sudo apt autoremove --purge -y && sudo apt autoclean -y
  echo ""
  echo "Limpeza de pacotes concluída."
  echo ""
  echo "Atualizando Snaps"
  sudo snap refresh
}

setup_firewall() {
  echo ""
  echo "Instalando / Atualizando UFW..."
  sudo apt update
  sudo apt install ufw -y
  echo ""
  echo "Configurando regras do firewall UFW..."

  if sudo ufw status | grep -q "Status: active"; then
    echo ""
    echo "O UFW já está ativo."
    if ! confirm "Deseja reconfigurar o firewall?"; then
      echo ""
      echo "Pulando configuração do firewall."
      return
    fi
  else
    if ! confirm "O firewall está inativo. Deseja habilitá-lo e configurá-lo agora?"; then
      echo ""
      echo "Pulando configuração do firewall."
      return
    fi
  fi

  echo ""
  echo "Habilitando UFW..."
  sudo systemctl enable ufw
  echo ""
  echo "Reiniciando/Resetando UFW..."
  sudo systemctl restart ufw
  echo ""
  sudo ufw --force reset
  echo ""
  echo "Definindo regra padrão de negação para tráfego de entrada..."
  sudo ufw default deny incoming
  echo ""
  echo "Tráfego de entrada negado (de fora) no UFW."
  echo ""
  echo "Permitindo conexões iniciadas deste sistema para fora..."
  sudo ufw default allow outgoing
  echo ""
  echo "Tráfego de saída permitido no UFW."
  echo ""
  echo "Habilitando e aplicando configurações ao UFW..."
  sudo ufw enable
  echo ""
  echo "UFW habilitado."
  echo ""
  echo "Recarregando UFW..."
  sudo ufw reload
  echo ""
  echo "UFW recarregado."

  if confirm "Deseja habilitar o registro de logs do UFW?"; then
    sudo ufw logging on
    log_status="habilitado"
    echo ""
    echo "Logs do UFW ativados"
  else
    sudo ufw logging off
    log_status="desabilitado"
    echo ""
    echo "Logs do UFW desativados"
  fi

  sudo ufw reload
  echo ""
  echo "Firewall UFW configurado e habilitado — logs $log_status, conexões de entrada negadas."
}

install_security_tools() {
  echo ""
  echo "Instalando ferramentas de segurança..."

  echo ""
  if confirm "Deseja instalar e configurar o auditd para auditoria de segurança?"; then
    sudo apt install -y auditd
    sudo systemctl enable auditd
    sudo systemctl start auditd
    echo ""
    echo "Auditd instalado e iniciado."
  fi

  echo ""
  
  if confirm "Deseja instalar e configurar o fail2ban para proteção contra força bruta?"; then
    sudo apt install -y fail2ban
    sudo systemctl enable fail2ban
    sudo systemctl start fail2ban
    echo ""
    echo "Fail2ban instalado e iniciado."
  fi
  
  echo ""
  echo "Instalação das ferramentas de segurança concluída."
}

install_zabbix_agent() {
  echo ""
  echo "Instalando agente Zabbix (LTS)..."

  if confirm "Deseja instalar o Agente Zabbix (LTS)?"; then
    wget https://repo.zabbix.com/zabbix/7.0/ubuntu/pool/main/z/zabbix-release/zabbix-release_latest_7.0+ubuntu24.04_all.deb
    sudo dpkg -i zabbix-release_latest_7.0+ubuntu24.04_all.deb
    echo ""
    echo "Atualizando cache do repositório apt..."
    sudo apt update
    echo ""
    echo "Instalando o agente Zabbix..."
    sudo apt install -y zabbix-agent2

    echo ""  
    echo "Habilitando e iniciando o agente Zabbix"
    sudo systemctl restart zabbix-agent2
    sudo systemctl enable zabbix-agent2
    
    echo ""
    echo "Agente Zabbix 2 instalado e iniciado - Você pode precisar definir o IP do servidor Zabbix no arquivo de configuração /etc/zabbix-agent/ e/ou no UFW para permitir conexões do Zabbix."
   else
    echo ""
    echo "Pulando instalação do agente Zabbix."
  fi
}

harden_system() {
  echo ""
  echo "Iniciando fortalecimento do sistema..."

  # Desativa serviços desnecessários
  disable_telemetry
  
  # Fortalecimento SSH
  harden_ssh
  
  # Habilita atualizações automáticas
  enable_automatic_updates
  
  # Instala ferramentas de segurança
  install_security_tools
  
  # Fortalecimento de rede
  harden_network
  
  echo "Fortalecimento do sistema concluído."
}

harden_ssh() {
  echo ""
  echo "Fortalecendo SSH..."

  if confirm "Deseja desativar o login root via SSH?"; then
    sudo sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
    echo "Login root desativado."
  else
    echo "Pulou desativação do login root."
  fi

  if confirm "Deseja desativar a autenticação por senha (forçar autenticação por chave)?"; then
    sudo sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
    echo "Autenticação por senha desativada."
  else
    echo "Pulou desativação da autenticação por senha."
  fi

  echo "Recarregando SSH para aplicar as alterações..."
  sudo systemctl reload ssh
  echo ""
  echo "Fortalecimento do SSH concluído."
}

enable_automatic_updates() {
  echo ""
  if confirm "Deseja habilitar atualizações automáticas de segurança?"; then
    echo "Habilitando atualizações automáticas de segurança..."
    sudo apt install -y unattended-upgrades
    sudo dpkg-reconfigure --priority=low unattended-upgrades
    echo "Atualizações automáticas de segurança habilitadas."
  else
    echo "Pulou configuração de atualizações automáticas de segurança."
  fi
  echo ""
}

harden_network() {
  echo ""
  echo "Fortalecendo configurações de rede..."

  SYSCTL_CONF="/etc/sysctl.d/99-harden-server.conf"
  sudo touch "$SYSCTL_CONF"
  sudo chmod 644 "$SYSCTL_CONF"

  apply_sysctl() {
    local key="$1"
    local value="$2"
    sudo sysctl -w "$key=$value"

    # Remove linha existente com a mesma chave, se houver
    sudo sed -i "/^$key\s*=.*/d" "$SYSCTL_CONF"

    # Adiciona nova configuração
    echo "$key = $value" | sudo tee -a "$SYSCTL_CONF" > /dev/null
  }

  if confirm "Deseja habilitar cookies SYN (proteção contra ataques SYN flood)?"; then
    apply_sysctl net.ipv4.tcp_syncookies 1
    echo "Cookies SYN habilitados."
  fi

  if confirm "Deseja ignorar todas as solicitações de ping ICMP?"; then
    apply_sysctl net.ipv4.icmp_echo_ignore_all 1
    echo "Solicitações de ping ICMP ignoradas."
  fi

  if confirm "Deseja desativar o roteamento de origem?"; then
    apply_sysctl net.ipv4.conf.all.accept_source_route 0
    echo "Roteamento de origem desativado."
  fi

  if confirm "Deseja habilitar filtragem de caminho reverso?"; then
    apply_sysctl net.ipv4.conf.all.rp_filter 1
    echo "Filtragem de caminho reverso habilitada."
  fi

  if confirm "Deseja definir tamanhos de buffer TCP?"; then
    apply_sysctl net.ipv4.tcp_rmem "4096 87380 16777216"
    apply_sysctl net.ipv4.tcp_wmem "4096 65536 16777216"
    echo "Tamanhos de buffer TCP definidos."
  fi

  if confirm "Deseja definir o número máximo de conexões de entrada?"; then
    apply_sysctl net.core.somaxconn 1024
    echo "Número máximo de conexões de entrada definido."
  fi

  if confirm "Deseja desativar o IPv6 neste sistema?"; then
    apply_sysctl net.ipv6.conf.all.disable_ipv6 1
    apply_sysctl net.ipv6.conf.default.disable_ipv6 1
    apply_sysctl net.ipv6.conf.lo.disable_ipv6 1
    echo "IPv6 foi desativado."
  fi

  sudo sysctl --system > /dev/null
  echo ""
  echo "Fortalecimento de rede aplicado e salvo em $SYSCTL_CONF."
}

print_help() {
  echo "Uso: ./harden-server-ptbr.sh [opções]"
  echo ""
  echo "  Opções:"
  echo "  --all            Executa todas as tarefas disponíveis (atualização, limpeza, fortalecimento, firewall, etc.)"
  echo "  --clean          Limpeza completa e remoção de arquivos temporários"
  echo "  --update         Apenas atualização (sem limpeza)"
  echo "  --harden         Aplica fortalecimento do sistema: telemetria off, ajustes SSH/rede, firewall, ferramentas de auditoria"
  echo "  --firewall       Configura e habilita o firewall UFW"
  echo "  --ssh            Fortalece a configuração do SSH (desativa login root, desativa autenticação por senha)"
  echo "  --auto-updates   Habilita atualizações automáticas de segurança"
  echo "  --security-tools Instala e configura auditd e fail2ban para proteção contra força bruta"
  echo "  --network        Fortalece configurações de rede (ex.: proteção SYN flood, ICMP, etc.)"
  echo "  --zabbix         Instala e configura o Agente Zabbix (LTS)"
  echo "  --logs           Limpa logs antigos"
}

### Ponto de entrada principal ###
main() {
  print_banner
  
  if [[ $# -eq 0 ]]; then
    print_help
    exit 0
  fi

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --clean) full_cleanup ;;
      --update) update_system ;;
      --harden) disable_telemetry; setup_firewall; install_security_tools; harden_ssh; harden_network ;;
      --firewall) setup_firewall ;;
      --ssh) harden_ssh ;;
      --auto-updates) enable_automatic_updates ;;
      --security-tools) install_security_tools ;;
      --network) harden_network ;;
      --zabbix) install_zabbix_agent ;;
      --all)
        update_system
        full_cleanup
        disable_telemetry
        setup_firewall
        install_security_tools
        harden_ssh
        harden_network
        enable_automatic_updates
        install_zabbix_agent
        ;;
      -v|--version) echo "Versão $VERSION"; exit 0 ;;
      -h|--help) print_help; exit 0 ;;
      *) echo "Opção desconhecida: $1"; print_help; exit 1 ;;
    esac
    shift
  done

  echo ""
  echo "Concluído. Não se esqueça de reiniciar se grandes atualizações ou upgrades de kernel foram instalados."
}

# Executa a função principal
main "$@"

#EOF
