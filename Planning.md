# O que temos  
- seletor de interface 
- dump tcp da interface selecionada 

# O que precisamos desenvolver 
- Pacote de filtros em camadas, por socket(AF_PACKET), nftables, eBPF/XDP
- Filtro a nivel do usuario parecido com tcpdump(socket) 
- Inserir regras com nftables 
- e mexer no kernel com eBPF/XDP
NIC → [XDP] → Driver → [TC Ingress] → Stack de Rede → [Netfilter/nftables] → Socket → Aplicação
                                          ↑
                              [AF_PACKET] (observa tudo, não bloqueia)

### libs 
- netring 
- nlink-nft (lida com politicas) 
- etherparse para tratar o pacote (frame)
- aya eBPF executar coisas no kernel, rodar programas em privilegios 
![https://ebpf.io/static/b4f7d64d4d04806a1de60126926d5f3a/ef3e7/syscall-hook.webp](image.png) 
a comunicação aqui nao é via processo -> syscal, mas eBPF direto com o recurso


### Funcionamento do eBF 
ele funciona como uma maquina virtual isolada(sandbox) dentro do kernel que executa programas orientados a eventos sem precisar alterar o codigo fonte do kernel e carregar modulos arriscados.

O funcionamento consiste em 
- Codigo é compilado para o bytecode eBPF 
- ao ser carregado via syscall bpf(), o verifier do kernel analisa todos os caminhos de esecução visando segurança
- O compilador JIT(just in time) traduz esse bytecode para codigo de maquina nativo 
-  O programa anexado a um hook, como syscall e evento de rede e o estado de telemetria é compartilhado com o espaço do usuario por meio de ebf MAps.


nesse projeto nao vou usar o eBPF, pq quero usar o std para facilitar minha vida, vamos deixar isso para trabalhos futuros kkkkkk
