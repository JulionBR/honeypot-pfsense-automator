import os
import subprocess
import re
import requests
import sys
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime

# --- 1. Carregamento e Configuração ---

# Carrega variáveis do arquivo .env
# Certifique-se de que o arquivo .env está no mesmo diretório
# ou forneça o caminho para ele em load_dotenv()
load_dotenv()

# Configs da OCI (Honeypot)
OCI_USER = os.getenv('OCI_USER')
OCI_HOST = os.getenv('OCI_HOST')
OCI_SSH_PORT = os.getenv('OCI_SSH_PORT', '22')
OCI_SSH_KEY_PATH = Path(os.getenv('OCI_SSH_KEY_PATH'))
OCI_LOG_PATH = os.getenv('OCI_LOG_PATH')

# Configs do pfSense (Firewall)
PFSENSE_HOST = os.getenv('PFSENSE_HOST')
PFSENSE_API_USER = os.getenv('PFSENSE_API_USER')
PFSENSE_API_TOKEN = os.getenv('PFSENSE_API_TOKEN')
PFSENSE_ALIAS_NAME = os.getenv('PFSENSE_ALIAS_NAME', 'Honeypot_Blocks')

# Configs Locais (Raspberry Pi / Máquina de Automação)
# Garante que o diretório de trabalho seja o do script
WORKING_DIR = Path(__file__).parent
WHITELIST_IPS = set(os.getenv('WHITELIST_IPS', '').split(','))

# Arquivos de Estado (locais no RPi)
NEW_LOG_FILE = WORKING_DIR / "alerts.log.new"
LAST_LOG_FILE = WORKING_DIR / "alerts.log.lastrun"
BLOCKED_IPS_FILE = WORKING_DIR / "ip_bloqueados.log"

# Padrão Regex para extrair IPs do log do Artillery
# Ex: Artillery[WARN]: Artillery has detected an attack from 148.230.193.82 ...
ATTACK_PATTERN = re.compile(r"detected an attack from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")

# Desabilitar avisos de SSL (InsecureRequestWarning) para pfSense com cert auto-assinado
# Não recomendado em produção real, mas útil em TCC.
requests.packages.urllib3.disable_warnings()

def log(message, level="INFO"):
    """Função simples de log no console."""
    print(f"[{datetime.now().isoformat()}] [{level}] {message}")

# --- 2. Funções de Execução ---

def fetch_log_file(config):
    """Baixa o log da OCI via SCP usando a chave SSH."""
    log(f"Baixando log de {config['OCI_HOST']}...")
    
    # Validação da chave SSH
    if not config['OCI_SSH_KEY_PATH'].exists():
        log(f"ERRO CRÍTICO: Chave SSH não encontrada em {config['OCI_SSH_KEY_PATH']}", "ERROR")
        return False
        
    scp_command = [
        "scp",
        "-P", config['OCI_SSH_PORT'],
        "-i", str(config['OCI_SSH_KEY_PATH']),
        "-o", "StrictHostKeyChecking=no",  # Evita prompts interativos
        "-o", "ConnectTimeout=15",       # Timeout de conexão
        f"{config['OCI_USER']}@{config['OCI_HOST']}:{config['OCI_LOG_PATH']}",
        str(NEW_LOG_FILE)
    ]
    
    try:
        # Executa o comando scp
        subprocess.run(scp_command, check=True, capture_output=True, text=True, timeout=30)
        log(f"Log baixado com sucesso para {NEW_LOG_FILE}")
        return True
    except subprocess.CalledProcessError as e:
        log(f"ERRO: Falha no SCP. {e.stderr}", "ERROR")
        return False
    except subprocess.TimeoutExpired:
        log("ERRO: Timeout do SCP. A VM OCI demorou para responder.", "ERROR")
        return False

def load_processed_ips():
    """Carrega os IPs que já foram bloqueados/processados."""
    if not BLOCKED_IPS_FILE.exists():
        return set()  # Retorna um set vazio se o arquivo não existe
    try:
        with open(BLOCKED_IPS_FILE, 'r') as f:
            return set(f.read().splitlines())
    except Exception as e:
        log(f"ERRO: Não foi possível ler o arquivo de IPs bloqueados: {e}", "ERROR")
        return set()

def find_new_attacks(processed_ips, config):
    """Compara o log novo com o antigo e extrai IPs novos e maliciosos."""
    log("Comparando logs para encontrar novos ataques...")
    
    new_lines = [] # Inicializa a lista de linhas

    if not LAST_LOG_FILE.exists():
        log("Arquivo de log anterior não encontrado. Definindo baseline. Nenhum IP será processado nesta execução.", "WARN")
        # Se é a primeira vez, NÃO processamos nada.
        # A função update_state_files() (chamada no 'main') moverá
        # o 'new' para 'lastrun', estabelecendo a baseline.
        return set() # Retorna um set vazio
    
    # --- INÍCIO DA CORREÇÃO (Método Python em vez de 'comm') ---
    else:
        log(f"Comparando {NEW_LOG_FILE.name} com {LAST_LOG_FILE.name} (método Python)...")
        try:
            # Carrega o log antigo (já processado) para um set (para consulta rápida)
            with open(LAST_LOG_FILE, 'r') as f_last:
                last_lines_set = set(f_last.read().splitlines())
            
            # Carrega o log novo (baixado) para uma lista (para manter a ordem)
            with open(NEW_LOG_FILE, 'r') as f_new:
                new_lines_list = f_new.read().splitlines()

            # Processa as linhas na ordem em que aparecem,
            # adicionando apenas as que não estavam no set do log antigo.
            new_lines = []
            for line in new_lines_list:
                if line not in last_lines_set:
                    new_lines.append(line)

        except Exception as e:
            log(f"ERRO: Falha ao comparar logs (Python): {e}", "ERROR")
            return None # Retorna None em vez de set() para sinalizar o erro
    # --- FIM DA CORREÇÃO ---

    if not new_lines:
        log("Nenhuma linha nova detectada no log.")
        return set()

    log(f"Detectadas {len(new_lines)} novas linhas.")
    
    ips_to_block = set()
    for line in new_lines:
        match = ATTACK_PATTERN.search(line)
        if match:
            ip = match.group(1)
            if ip in config['WHITELIST_IPS']:
                log(f"IP {ip} está na whitelist. Ignorando.")
            elif ip in processed_ips:
                log(f"IP {ip} já foi processado anteriormente. Ignorando.")
            else:
                log(f"Novo IP malicioso encontrado: {ip}")
                ips_to_block.add(ip)
            
    return ips_to_block

def block_ip_on_pfsense(ip, config):
    """
    Envia uma requisição de API para o pfSense para bloquear o IP.
    Usa o objeto 'config' em vez de variáveis globais.
    """
    log(f"Tentando bloquear IP {ip} no pfSense via API...")
    
    api_url = f"{config['PFSENSE_HOST']}/api/v1/firewall/alias/entry"
    
    auth = (config['PFSENSE_API_USER'], config['PFSENSE_API_TOKEN'])
    
    payload = {
        "name": config['PFSENSE_ALIAS_NAME'],
        "address": ip,
        "descr": f"Honeypot OCI Block: {ip}",
        "apply": True
    }
    
    try:
        # ATENÇÃO: verify=False desabilita a verificação do certificado SSL.
        response = requests.post(api_url, auth=auth, json=payload, verify=False, timeout=10)
        
        if response.status_code in [200, 201]:
            log(f"SUCESSO: IP {ip} adicionado ao alias '{config['PFSENSE_ALIAS_NAME']}' no pfSense.")
            return True
        else:
            log(f"ERRO DE API: pfSense retornou status {response.status_code}", "ERROR")
            log(f"Resposta: {response.text}", "ERROR")
            return False
            
    except requests.exceptions.ConnectionError:
        log(f"ERRO DE CONEXÃO: Não foi possível conectar ao pfSense em {config['PFSENSE_HOST']}", "ERROR")
        return False
    except Exception as e:
        log(f"ERRO DE API desconhecido: {e}", "ERROR")
        return False

def apply_pfsense_changes(config):
    """Envia o comando 'Apply Changes' para o pfSense."""
    log("Enviando 'Apply Changes' para o pfSense...")
    api_url = f"{config['PFSENSE_HOST']}/api/v1/firewall/apply"
    auth = (config['PFSENSE_API_USER'], config['PFSENSE_API_TOKEN'])
    payload = {} 
    
    try:
        response = requests.post(api_url, auth=auth, json=payload, verify=False, timeout=30) 
        
        if response.status_code == 200:
            log("SUCESSO: pfSense 'Apply Changes' concluído.")
            return True
        else:
            log(f"ERRO DE API: 'Apply Changes' falhou. Status {response.status_code}", "ERROR")
            log(f"Resposta: {response.text}", "ERROR")
            return False
    except Exception as e:
        log(f"ERRO DE CONEXÃO: Falha ao enviar 'Apply Changes': {e}", "ERROR")
        return False

def update_state_files(successfully_blocked_ips):
    """Atualiza o log 'lastrun' e o 'ip_bloqueados.log'."""
    log("Atualizando arquivos de estado locais...")
    try:
        # 1. Adiciona os IPs que foram bloqueados com sucesso ao arquivo de estado
        if successfully_blocked_ips:
            with open(BLOCKED_IPS_FILE, 'a') as f:
                for ip in successfully_blocked_ips:
                    f.write(f"{ip}\n")
            log(f"Adicionados {len(successfully_blocked_ips)} novos IPs ao {BLOCKED_IPS_FILE.name}")
        
        # 2. Substitui o log antigo pelo novo (operação atômica)
        # Esta é a etapa mais importante para o gerenciamento de estado.
        log(f"Movendo {NEW_LOG_FILE.name} para {LAST_LOG_FILE.name}...")
        os.replace(NEW_LOG_FILE, LAST_LOG_FILE)
        log("Arquivos de estado atualizados.")
        
    except Exception as e:
        log(f"ERRO CRÍTICO: Falha ao atualizar arquivos de estado: {e}", "ERROR")
        # Propositalmente não removemos o NEW_LOG_FILE para não perder dados.

# --- 3. Execução Principal ---

def main():
    log("Iniciando script de automação de bloqueio...")
    
    # --- Carregamento de config DENTRO do main ---
    
    # Carrega variáveis do arquivo .env
    load_dotenv()

    # Monta um dicionário de configuração
    config = {
        'OCI_USER': os.getenv('OCI_USER'),
        'OCI_HOST': os.getenv('OCI_HOST'),
        'OCI_SSH_PORT': os.getenv('OCI_SSH_PORT', '22'),
        'OCI_SSH_KEY_PATH': os.getenv('OCI_SSH_KEY_PATH'), # Carrega como string primeiro
        'OCI_LOG_PATH': os.getenv('OCI_LOG_PATH'),
        'PFSENSE_HOST': os.getenv('PFSENSE_HOST'),
        'PFSENSE_API_USER': os.getenv('PFSENSE_API_USER'),
        'PFSENSE_API_TOKEN': os.getenv('PFSENSE_API_TOKEN'),
        'PFSENSE_ALIAS_NAME': os.getenv('PFSENSE_ALIAS_NAME', 'Honeypot_Blocks'),
        'WHITELIST_IPS': set(os.getenv('WHITELIST_IPS', '').split(','))
    }
    
    # Validação para garantir que as variáveis críticas existem
    for key in ['OCI_USER', 'OCI_HOST', 'OCI_SSH_PORT', 'OCI_SSH_KEY_PATH', 'OCI_LOG_PATH', 'PFSENSE_HOST', 'PFSENSE_API_USER', 'PFSENSE_API_TOKEN']:
        if not config[key]:
            log(f"ERRO CRÍTTICO: Variável '{key}' não encontrada no arquivo .env.", "FATAL")
            sys.exit(1)
            
    # Converte o caminho da chave para Path DEPOIS de verificar que não é Nulo
    config['OCI_SSH_KEY_PATH'] = Path(config['OCI_SSH_KEY_PATH'])
    # --------------------------------------------------------

    # Garante que o diretório de trabalho existe
    WORKING_DIR.mkdir(parents=True, exist_ok=True)
    
    # 1. Baixar o log
    # Agora passando o 'config'
    if not fetch_log_file(config):
        log("Encerrando script devido à falha no download do log.", "FATAL")
        sys.exit(1)
    
    # 2. Carregar IPs já bloqueados
    processed_ips = load_processed_ips()
    
    # 3. Encontrar novos IPs
    # Agora passando o 'config'
    ips_to_block = find_new_attacks(processed_ips, config)
    
    # --- INÍCIO DA CORREÇÃO LÓGICA ---
    # Se a função find_new_attacks falhou (retornou None), paramos aqui.
    if ips_to_block is None:
        log("Encerrando script devido a erro na comparação de logs. Arquivos de estado NÃO serão atualizados.", "FATAL")
        sys.exit(1) # Sai e NÃO chama update_state_files
    # --- FIM DA CORREÇÃO LÓGICA ---
    
    if not ips_to_block:
        log("Nenhum IP novo para bloquear.")
    
    successfully_blocked = []
    
    # 4. Bloquear cada novo IP
    for ip in ips_to_block:
        # Agora passando o 'config'
        if block_ip_on_pfsense(ip, config):
            successfully_blocked.append(ip)
        else:
            log(f"Falha ao bloquear {ip}. Será tentado novamente na próxima execução.")
    
    # 4.5. Aplicar as mudanças no pfSense, SE houveram novos bloqueios
    if successfully_blocked:
        log(f"{len(successfully_blocked)} IPs foram adicionados ao Alias. Aplicando mudanças...")
        apply_pfsense_changes(config)
    else:
        log("Nenhuma mudança para aplicar no pfSense.")
    
    # 5. Atualizar arquivos de estado (só é chamado se tudo acima deu certo)
    update_state_files(successfully_blocked)

    log("Script de automação de bloqueio finalizado.")

# --- Ponto de Entrada Principal ---

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERRO NÃO TRATADO: {e}", "FATAL")
        sys.exit(1)