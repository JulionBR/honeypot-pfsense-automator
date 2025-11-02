# HoneySense: Sistema de Defesa Ativa de Baixo Custo com Honeypot OCI e pfSense

Este repositório contém o código e a documentação do projeto de Artigo Científico para o curso de Tecnologia em Redes de Computadores da FATEC Osasco.

O projeto implementa um sistema de defesa ativa de baixo custo (SOAR - *Security Orchestration, Automation, and Response*). Ele utiliza um honeypot (Artillery) hospedado na nuvem (OCI) como sensor de ameaças. As detecções são processadas por um script Python em um Raspberry Pi, que orquestra automaticamente o bloqueio dos IPs maliciosos no firewall pfSense via API.

## Arquitetura de Segurança

A arquitetura do projeto é baseada em **Defesa em Profundidade** e **Zonas de Confiança**, utilizando um modelo "Pull" para garantir a segurança da rede interna.

1.  **Sensor (Zona Não Confiável - OCI):** Uma VM na Oracle Cloud Infrastructure (OCI) Free Tier executa o honeypot Artillery e fica exposta à Internet. Esta VM é tratada como "comprometida".
2.  **Orquestrador (Zona Confiável - Rede Interna):** Um Raspberry Pi (ou qualquer máquina Linux) fica na rede interna "confiável". Ele é o único com permissão para acessar o pfSense.
3.  **Atuador (Gateway - Rede Interna):** O firewall pfSense atua como o gateway da rede.

O fluxo de dados é crucial:

  * O Raspberry Pi (confiável) **inicia** uma conexão `scp` para a VM OCI (não confiável) e **puxa** (`pull`) os logs.
  * A VM OCI **nunca** inicia uma conexão para dentro da rede interna.
  * O Raspberry Pi (confiável) **inicia** uma conexão via API para o pfSense (confiável) e **empurra** (`push`) as regras de bloqueio.

### Diagrama da Arquitetura

```mermaid
graph TD
    subgraph "Internet (Zona Externa)"
        A(Atacante)
    end

    subgraph "Nuvem OCI (Zona DMZ / Não Confiável)"
        H[VM OCI: Honeypot Artillery]
        H_LOG(alerts.log)
        H -- Gera --> H_LOG
    end

    subgraph "Rede Interna (Zona Confiável)"
        R[Raspberry Pi]
        P[Firewall pfSense]
        SCRIPT(blocker.py)
        CRON(Cron Job)
        
        R -- Contém --> SCRIPT
        R -- Contém --> CRON
        
        CRON -- Dispara --> SCRIPT
        SCRIPT -- 1. Puxa (SCP) --> H_LOG
        SCRIPT -- 2. Envia (API) --> P
    end

    A -- Tenta Atacar --> H
    P -- Bloqueia --> A
```

-----

## Funcionalidades Principais

  * **Detecção de Baixo Custo:** Utiliza os recursos "Free Tier" da OCI e um Raspberry Pi.
  * **Defesa Ativa:** Bloqueia atacantes automaticamente no firewall de perímetro, em vez de apenas registrar o ataque.
  * **Arquitetura Segura:** Isola o sensor (honeypot) da rede interna, impedindo que um comprometimento do honeypot afete o firewall.
  * **Orquestração:** O script `blocker.py` centraliza a lógica de coleta, análise e resposta.

## Configuração e Instalação

O sistema é dividido em três partes que precisam ser configuradas.

### Parte 1: O Sensor (VM OCI)

1.  **Provisionar VM:** Crie uma VM "Always Free" na OCI (Ubuntu 22.04 recomendado).
2.  **Configurar Acesso SSH:**
      * Configure o SSH para rodar em uma porta não padrão (ex: `2222`).
      * Desabilite a autenticação por senha, permitindo apenas por chave pública.
      * Adicione a chave pública do seu Raspberry Pi (que será criada na Parte 3) ao arquivo `~/.ssh/authorized_keys` do usuário (`ubuntu`).
3.  **Instalar Honeypot (Artillery):**
      * Instale o Artillery (ou outro honeypot) e suas dependências.
      * Configure o Artillery para monitorar as portas desejadas (ex: 22, 23, 80, 443, 8080).
      * Crie um serviço `systemd` (`/etc/systemd/system/artillery.service`) para que o Artillery rode automaticamente (veja o exemplo no [histórico da conversa](https://www.google.com/search?q=httpsindo-para-o-github)).
4.  **Configurar Firewall (OCI Security List):**
      * No painel da OCI, configure o "Network Security Group" ou "Security List" da VM para permitir tráfego **Ingress (Entrada)** nas portas do honeypot (TCP 23, 80, 443, 8080) e na sua porta SSH (TCP 2222).

### Parte 2: O Atuador (Firewall pfSense)

1.  **Habilitar Acesso HTTPS:**
      * Vá para **System \> Advanced \> Admin Access**.
      * Mude o **Protocol** para `HTTPS (SSL/TLS)`.
      * Salve e reconecte-se ao pfSense via `https://`.
2.  **Instalar Pacote da API:**
      * Vá para **System \> Package Manager \> Available Packages**.
      * Procure por `pfsense-api` e clique em **Install**.
3.  **Configurar Autenticação da API:**
      * Vá para **System \> API**.
      * Marque **Enable API**.
      * Mude o **Authentication Mode** para `Local Database (default)`.
      * Salve.
4.  **Criar o Alias de Bloqueio:**
      * Vá para **Firewall \> Aliases**.
      * Clique em **Add**.
      * **Name:** `Honeypot_Blocks` (ou o nome definido no seu `.env`).
      * **Type:** `Host(s)`.
      * **Description:** `IPs bloqueados automaticamente pelo Honeypot`.
      * Salve e clique em **Apply Changes**.
5.  **Criar a Regra de Firewall:**
      * Vá para **Firewall \> Rules \> WAN**.
      * Clique em **Add** (com a seta para cima, para adicionar ao topo).
      * **Action:** `Block`
      * **Interface:** `WAN`
      * **Protocol:** `Any`
      * **Source (Origem):** Type `Single host or alias`. No campo abaixo, digite `Honeypot_Blocks`.
      * **Destination (Destino):** `Any`
      * **Description:** `Regra de bloqueio automático do Honeypot`.
      * Salve e clique em **Apply Changes**.

  <img width="500" alt="Image" src="https://github.com/user-attachments/assets/ad7c4cb3-da32-46fc-a9cd-8f0a4e1fdd80" />

<img width="500" alt="Image" src="https://github.com/user-attachments/assets/98ba9744-6cee-4395-8d46-55879333a79d" />

### Parte 3: O Orquestrador (Raspberry Pi)

1.  **Renomear Diretório (Recomendado):**
      * Nomes de diretório com espaços (como "automação tcc") podem causar problemas em scripts e no `cron`. Renomeie:
    <!-- end list -->
    ```bash
    mv "~/automação tcc" ~/automacao_tcc
    cd ~/automacao_tcc
    ```
2.  **Clonar o Repositório (Se aplicável):**
    ```bash
    git clone https://github.com/[SEU_USUARIO]/[SEU_REPOSITORIO].git
    cd [SEU_REPOSITORIO]
    ```
3.  **Criar Chave SSH para OCI:**
    ```bash
    ssh-keygen -t ed25519 -f ./oci_key
    ```
      * Isso cria `oci_key` (chave privada) e `oci_key.pub` (chave pública).
      * **Importante:** Copie o conteúdo de `oci_key.pub` para o `authorized_keys` da sua VM OCI (Parte 1, Passo 2).
4.  **Configurar Ambiente Python:**
    ```bash
    # Instalar o módulo venv (se necessário)
    sudo apt install python3-venv

    # Criar o ambiente virtual
    python3 -m venv venv

    # Ativar o ambiente virtual
    source venv/bin/activate

    # Instalar as bibliotecas
    pip install -r requirements.txt
    ```
5.  **Configurar Credenciais:**
      * Copie o arquivo de exemplo e edite-o:
    <!-- end list -->
    ```bash
    cp .env.example .env
    nano .env
    ```
      * Preencha **todas** as variáveis com seus IPs, usuários, senhas e caminhos corretos. O `OCI_SSH_KEY_PATH` deve ser o caminho absoluto, ex: `/home/tcc/automacao_tcc/oci_key`.

-----

## Uso e Automação

O script foi projetado para ser executado periodicamente.

### Teste Manual

Você pode executar o script manualmente a qualquer momento (com o `venv` ativo):

```bash
(venv) tcc@raspberry:~/automacao_tcc $ python3 blocker.py
```

Isso irá disparar o fluxo completo: download, análise, bloqueio e aplicação de regras.

<img width="500" alt="Image" src="https://github.com/user-attachments/assets/b10c068f-e2d2-4808-9214-33ccc2ad55d7" />

### Agendamento com Cron (Automação Real)

Para rodar o script automaticamente (ex: a cada 5 minutos), edite o `crontab`:

```bash
crontab -e
```

Adicione a seguinte linha no final do arquivo, ajustando os caminhos para sua realidade:

```crontab
*/5 * * * * /home/tcc/automacao_tcc/venv/bin/python3 /home/tcc/automacao_tcc/blocker.py >> /home/tcc/automacao_tcc/cron.log 2>&1
```

**Explicação da linha do `cron`:**

  * `*/5 * * * *`: Executa a cada 5 minutos.
  * `/home/tcc/automacao_tcc/venv/bin/python3`: Caminho absoluto para o executável Python *dentro* do seu ambiente virtual. (Use `which python3` com o venv ativo para confirmar este caminho).
  * `/home/tcc/automacao_tcc/blocker.py`: Caminho absoluto para o seu script.
  * `>> /home/tcc/automacao_tcc/cron.log 2>&1`: Redireciona toda a saída (logs `INFO`, `ERROR`, etc.) para um arquivo de log, para que você possa depurar falhas.

## Resultados

O sistema foi validado com sucesso.

  * **Detecção:** O honeypot na OCI registra tentativas de acesso de IPs externos.
  * **Bloqueio:** O script no Raspberry Pi processa os logs e envia os IPs maliciosos para o pfSense.
  * **Efetividade:** O pfSense popula o Alias `Honeypot_Blocks` e a regra de firewall bloqueia novas tentativas desses IPs.

## Considerações de Segurança

  * **NUNCA** faça `commit` do seu arquivo `.env` ou da sua chave `oci_key`. O arquivo `.gitignore` neste repositório já está configurado para ignorá-los.
  * **Whitelist:** Adicione o IP da sua casa/trabalho ao `WHITELIST_IPS` no `.env` para evitar se bloquear acidentalmente.
  * **Firewall OCI:** Restrinja a porta SSH (ex: `2222`) da VM OCI para aceitar conexões apenas do IP da sua rede interna (Raspberry Pi/pfSense).
  * **Firewall pfSense:** Restrinja o acesso à API do pfSense (porta `443` ou `8443`) para aceitar conexões apenas do IP interno do seu Raspberry Pi.
